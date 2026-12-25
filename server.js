import 'dotenv/config';
import express from 'express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import rateLimit from 'express-rate-limit';
import { init, waitForDb, q, tx, move, settings } from './db.js';
import { startEngine } from './engine.js';

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
app.use(cookieParser());
app.use(express.static('public'));

const SECRET = process.env.JWT_SECRET || 'dev_secret';
const sign = u => jwt.sign({ id: u.id, role: u.role }, SECRET, { expiresIn: '7d' });

function auth(role) {
  return (req, res, next) => {
    try {
      const p = jwt.verify(req.cookies.tok || '', SECRET);
      if (role && p.role !== role) return res.status(403).json({ error: 'forbidden' });
      req.uid = p.id;
      next();
    } catch {
      res.status(401).json({ error: 'unauthorized' });
    }
  };
}
const pub = u => ({ id: u.id, phone: u.phone, balance: Number(u.balance), role: u.role });

app.get('/healthz', async (req, res) => {
  try { await q('SELECT 1'); res.json({ ok: true }); }
  catch (e) { res.status(503).json({ ok: false, error: e.message }); }
});

/* ---------- auth ---------- */
const authLimit = rateLimit({ windowMs: 60_000, max: 12 });

app.post('/api/auth/signup', authLimit, async (req, res) => {
  const { phone, password } = req.body || {};
  if (!phone || !password || password.length < 6) return res.status(400).json({ error: 'phone and 6+ char password required' });
  if (await q('SELECT 1 FROM users WHERE phone = $1', [phone]).then(r => r.rows.length)) {
    return res.status(409).json({ error: 'phone already registered' });
  }
  const hash = await bcrypt.hash(password, 10);
  const cfg = await settings();
  const { rows } = await q("INSERT INTO users (phone, password_hash) VALUES ($1,$2) RETURNING *", [phone, hash]);
  if (cfg.signupBonus > 0) await tx(c => move(c, rows[0].id, cfg.signupBonus, 'signup_bonus'));
  res.cookie('tok', sign(rows[0]), { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 6048e5 });
  res.json({ user: pub(rows[0]) });
});

app.post('/api/auth/login', authLimit, async (req, res) => {
  const { phone, password } = req.body || {};
  const { rows } = await q('SELECT * FROM users WHERE phone = $1', [phone]);
  if (!rows.length || !(await bcrypt.compare(password || '', rows[0].password_hash))) {
    return res.status(401).json({ error: 'wrong phone or password' });
  }
  if (rows[0].is_banned) return res.status(403).json({ error: 'account banned' });
  res.cookie('tok', sign(rows[0]), { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 6048e5 });
  res.json({ user: pub(rows[0]) });
});

app.post('/api/auth/logout', (req, res) => { res.clearCookie('tok'); res.json({ ok: true }); });

app.get('/api/me', auth(), async (req, res) => {
  const { rows } = await q('SELECT * FROM users WHERE id = $1', [req.uid]);
  if (!rows.length) return res.status(401).json({ error: 'gone' });
  const cfg = await settings();
  res.json({
    user: pub(rows[0]),
    cfg: {
      siteName: cfg.siteName, payout: Math.min(cfg.payout, 2 * (1 - cfg.rake)),
      minStake: cfg.minStake, maxStake: cfg.maxStake, upiId: cfg.upiId,
      rake: cfg.rake, maintenance: cfg.maintenance
    }
  });
});

/* ---------- game ---------- */
app.get('/api/state', auth(), async (req, res) => {
  const cfg = await settings();
  const { rows: cur } = await q("SELECT * FROM rounds WHERE status IN ('open','locked') ORDER BY id DESC LIMIT 1");
  const { rows: last } = await q("SELECT * FROM rounds WHERE status='settled' ORDER BY id DESC LIMIT 1");
  const { rows: hist } = await q(
    "SELECT id, winner, lock_red, lock_green FROM rounds WHERE status='settled' ORDER BY id DESC LIMIT 14"
  );
  const { rows: me } = await q('SELECT balance FROM users WHERE id = $1', [req.uid]);

  const r = cur[0] || null;
  let mine = [];
  if (r) {
    mine = (await q('SELECT side, amount FROM bets WHERE round_id = $1 AND user_id = $2', [r.id, req.uid])).rows;
  }
  let lastOut = null;
  if (last[0]) {
    lastOut = {
      id: last[0].id, winner: last[0].winner,
      red: Number(last[0].lock_red), green: Number(last[0].lock_green),
      mine: (await q('SELECT side, amount, payout FROM bets WHERE round_id = $1 AND user_id = $2', [last[0].id, req.uid])).rows
    };
  }

  res.json({
    balance: Number(me[0]?.balance || 0),
    payout: Math.min(cfg.payout, 2 * (1 - cfg.rake)),
    rake: cfg.rake,
    round: r && {
      id: r.id, status: r.status,
      red: Number(r.red_total), green: Number(r.green_total),
      locksAt: new Date(r.locks_at).getTime(), endsAt: new Date(r.ends_at).getTime(),
      seedHash: r.seed_hash, seed: r.status === 'settled' ? r.seed : null,
      snapshotHash: r.snapshot_hash
    },
    last: lastOut,
    mine,
    hist
  });
});

const betLimit = rateLimit({ windowMs: 1000, max: 8, keyGenerator: r => String(r.uid || r.ip) });

app.post('/api/bet', auth(), betLimit, async (req, res) => {
  const side = req.body?.side;
  const amount = Math.floor(Number(req.body?.amount));
  const cfg = await settings();
  if (!['red', 'green'].includes(side)) return res.status(400).json({ error: 'bad side' });
  if (!Number.isFinite(amount) || amount < cfg.minStake || amount > cfg.maxStake) {
    return res.status(400).json({ error: `stake must be ${cfg.minStake}-${cfg.maxStake}` });
  }
  try {
    const out = await tx(async c => {
      const { rows } = await c.query("SELECT * FROM rounds ORDER BY id DESC LIMIT 1 FOR UPDATE");
      const r = rows[0];
      if (!r || r.status !== 'open') throw new Error('round closed');
      if (Date.now() >= new Date(r.locks_at).getTime()) throw new Error('betting locked');
      const { rows: u } = await c.query('SELECT balance, is_banned FROM users WHERE id = $1 FOR UPDATE', [req.uid]);
      if (u[0].is_banned) throw new Error('account banned');
      if (Number(u[0].balance) < amount) throw new Error('insufficient balance');
      await move(c, req.uid, -amount, 'bet', String(r.id), side);
      await c.query('INSERT INTO bets (round_id, user_id, side, amount) VALUES ($1,$2,$3,$4)', [r.id, req.uid, side, amount]);
      await c.query(
        'UPDATE rounds SET red_total = red_total + $2, green_total = green_total + $3 WHERE id = $1',
        [r.id, side === 'red' ? amount : 0, side === 'green' ? amount : 0]
      );
      const { rows: b } = await c.query('SELECT balance FROM users WHERE id = $1', [req.uid]);
      return { balance: Number(b[0].balance) };
    });
    res.json(out);
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

/* ---------- money ---------- */
app.get('/api/wallet', auth(), async (req, res) => {
  const { rows } = await q('SELECT delta, type, note, created_at FROM ledger WHERE user_id = $1 ORDER BY id DESC LIMIT 40', [req.uid]);
  const deps = (await q('SELECT id, amount, status, created_at FROM deposits WHERE user_id = $1 ORDER BY id DESC LIMIT 10', [req.uid])).rows;
  const wds = (await q('SELECT id, amount, status, created_at FROM withdrawals WHERE user_id = $1 ORDER BY id DESC LIMIT 10', [req.uid])).rows;
  res.json({ ledger: rows, deposits: deps, withdrawals: wds });
});

app.post('/api/deposit', auth(), async (req, res) => {
  const amount = Math.floor(Number(req.body?.amount));
  if (!amount || amount < 1) return res.status(400).json({ error: 'bad amount' });
  await q('INSERT INTO deposits (user_id, amount, utr) VALUES ($1,$2,$3)', [req.uid, amount, String(req.body?.utr || '')]);
  res.json({ ok: true });
});

app.post('/api/withdraw', auth(), async (req, res) => {
  const amount = Math.floor(Number(req.body?.amount));
  const upi = String(req.body?.upi || '').trim();
  if (!amount || amount < 100) return res.status(400).json({ error: 'minimum withdrawal is 100' });
  if (!upi) return res.status(400).json({ error: 'upi id required' });
  try {
    await tx(async c => {
      const { rows } = await c.query('SELECT balance FROM users WHERE id = $1 FOR UPDATE', [req.uid]);
      if (Number(rows[0].balance) < amount) throw new Error('insufficient balance');
      await move(c, req.uid, -amount, 'withdraw_hold', null, upi);
      await c.query('INSERT INTO withdrawals (user_id, amount, upi) VALUES ($1,$2,$3)', [req.uid, amount, upi]);
    });
    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

/* ---------- admin ---------- */
const admin = auth('admin');
const log = (id, action, meta) => q('INSERT INTO audit (admin_id, action, meta) VALUES ($1,$2,$3)', [id, action, meta]);

app.get('/api/admin/stats', admin, async (req, res) => {
  const one = async s => Number((await q(s)).rows[0].n);
  res.json({
    turnover: await one('SELECT COALESCE(SUM(amount),0) n FROM bets'),
    house: await one('SELECT COALESCE(SUM(house_profit),0) n FROM rounds'),
    rake: await one('SELECT COALESCE(SUM(rake),0) n FROM rounds'),
    users: await one("SELECT COUNT(*) n FROM users WHERE role = 'user'"),
    owed: await one("SELECT COALESCE(SUM(balance),0) n FROM users WHERE role = 'user'"),
    pendingWd: await one("SELECT COUNT(*) n FROM withdrawals WHERE status='pending'"),
    pendingDep: await one("SELECT COUNT(*) n FROM deposits WHERE status='pending'"),
    rounds: await one("SELECT COUNT(*) n FROM rounds WHERE status='settled'")
  });
});

app.get('/api/admin/users', admin, async (req, res) => {
  const { rows } = await q(
    "SELECT id, phone, role, balance, is_banned, created_at FROM users WHERE phone ILIKE $1 ORDER BY id DESC LIMIT 100",
    [`%${req.query.q || ''}%`]
  );
  res.json(rows);
});

app.post('/api/admin/users/:id/adjust', admin, async (req, res) => {
  const delta = Math.floor(Number(req.body?.delta));
  if (!delta) return res.status(400).json({ error: 'bad delta' });
  await tx(c => move(c, req.params.id, delta, 'admin_adjust', null, String(req.body?.note || '')));
  await log(req.uid, 'adjust', { user: req.params.id, delta });
  res.json({ ok: true });
});

app.post('/api/admin/users/:id/ban', admin, async (req, res) => {
  await q('UPDATE users SET is_banned = NOT is_banned WHERE id = $1', [req.params.id]);
  await log(req.uid, 'ban_toggle', { user: req.params.id });
  res.json({ ok: true });
});

app.get('/api/admin/withdrawals', admin, async (req, res) => {
  const { rows } = await q(
    "SELECT w.*, u.phone FROM withdrawals w JOIN users u ON u.id = w.user_id WHERE w.status = $1 ORDER BY w.id DESC LIMIT 100",
    [req.query.status || 'pending']
  );
  res.json(rows);
});

app.post('/api/admin/withdrawals/:id', admin, async (req, res) => {
  const action = req.body?.action;
  try {
    await tx(async c => {
      const { rows } = await c.query('SELECT * FROM withdrawals WHERE id = $1 FOR UPDATE', [req.params.id]);
      const w = rows[0];
      if (!w || w.status !== 'pending') throw new Error('already processed');
      if (action === 'approve') {
        await c.query("UPDATE withdrawals SET status='paid', note=$2 WHERE id=$1", [w.id, String(req.body?.note || '')]);
      } else {
        await move(c, w.user_id, Number(w.amount), 'withdraw_refund', String(w.id));
        await c.query("UPDATE withdrawals SET status='rejected', note=$2 WHERE id=$1", [w.id, String(req.body?.note || '')]);
      }
    });
    await log(req.uid, 'withdraw_' + action, { id: req.params.id });
    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

app.get('/api/admin/deposits', admin, async (req, res) => {
  const { rows } = await q(
    "SELECT d.*, u.phone FROM deposits d JOIN users u ON u.id = d.user_id WHERE d.status = $1 ORDER BY d.id DESC LIMIT 100",
    [req.query.status || 'pending']
  );
  res.json(rows);
});

app.post('/api/admin/deposits/:id', admin, async (req, res) => {
  try {
    await tx(async c => {
      const { rows } = await c.query('SELECT * FROM deposits WHERE id = $1 FOR UPDATE', [req.params.id]);
      const d = rows[0];
      if (!d || d.status !== 'pending') throw new Error('already processed');
      if (req.body?.action === 'approve') {
        await move(c, d.user_id, Number(d.amount), 'deposit', String(d.id));
        await c.query("UPDATE deposits SET status='approved' WHERE id=$1", [d.id]);
      } else {
        await c.query("UPDATE deposits SET status='rejected' WHERE id=$1", [d.id]);
      }
    });
    await log(req.uid, 'deposit_' + req.body?.action, { id: req.params.id });
    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

app.get('/api/admin/settings', admin, async (req, res) => {
  const { rows } = await q('SELECT key, value FROM settings');
  res.json(Object.fromEntries(rows.map(r => [r.key, r.value])));
});

app.post('/api/admin/settings', admin, async (req, res) => {
  const body = { ...req.body };
  if (body.payout_multiplier !== undefined) {
    const p = parseFloat(body.payout_multiplier);
    if (!(p > 1.4 && p <= 2.0)) return res.status(400).json({ error: 'payout must be between 1.41 and 2.0' });
  }
  if (body.rake_pct !== undefined) {
    const r = parseFloat(body.rake_pct);
    if (!(r >= 0.01 && r <= 0.1)) return res.status(400).json({ error: 'rake must be 0.01-0.10' });
  }
  if (body.min_stake !== undefined && body.max_stake !== undefined && +body.min_stake >= +body.max_stake) {
    return res.status(400).json({ error: 'min stake must be below max stake' });
  }
  for (const [k, v] of Object.entries(body)) {
    await q('INSERT INTO settings (key, value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value = $2', [k, String(v)]);
  }
  await log(req.uid, 'settings', body);
  res.json({ ok: true });
});

app.get('/api/admin/rounds', admin, async (req, res) => {
  res.json((await q('SELECT * FROM rounds ORDER BY id DESC LIMIT 60')).rows);
});

app.get('/api/admin/audit', admin, async (req, res) => {
  res.json((await q('SELECT * FROM audit ORDER BY id DESC LIMIT 100')).rows);
});

/* ---------- boot ---------- */
const PORT = process.env.PORT || 3000;

try {
  await waitForDb();
  await init();
  startEngine();
  app.listen(PORT, () => console.log('up on ' + PORT));
} catch (e) {
  console.error('boot failed:', e.message);
  process.exit(1);
}
