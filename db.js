import pg from 'pg';
import bcrypt from 'bcryptjs';

const url = (process.env.DATABASE_URL || '')
  .trim()
  .replace(/^psql\s+/i, '')
  .replace(/^['"]|['"]$/g, '')
  .trim();

if (!url) {
  console.error('FATAL: DATABASE_URL is not set. Add it in Render -> Environment, then redeploy.');
  process.exit(1);
}
if (!/^postgres(ql)?:\/\//.test(url)) {
  console.error('FATAL: DATABASE_URL is not a postgres URL. Prefix seen:', url.slice(0, 24));
  process.exit(1);
}

console.log('db host:', new URL(url).host);

export const pool = new pg.Pool({
  connectionString: url,
  ssl: url.includes('localhost') ? false : { rejectUnauthorized: false },
  max: 10,
  connectionTimeoutMillis: 10000
});

pool.on('error', e => console.error('pg idle error:', e.message));

export const q = (t, p) => pool.query(t, p);

export async function waitForDb(tries = 8) {
  for (let i = 1; i <= tries; i++) {
    try {
      await pool.query('SELECT 1');
      console.log('db reachable');
      return;
    } catch (e) {
      console.error(`db attempt ${i}/${tries} failed: ${e.message}`);
      if (i === tries) throw e;
      await new Promise(r => setTimeout(r, 3000));
    }
  }
}

export async function tx(fn) {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (e) {
    await c.query('ROLLBACK');
    throw e;
  } finally {
    c.release();
  }
}

export async function move(c, userId, delta, type, ref = null, note = null) {
  const { rows } = await c.query(
    'UPDATE users SET balance = balance + $2 WHERE id = $1 RETURNING balance',
    [userId, delta]
  );
  if (!rows.length) throw new Error('no user');
  await c.query(
    'INSERT INTO ledger (user_id, delta, balance_after, type, ref, note) VALUES ($1,$2,$3,$4,$5,$6)',
    [userId, delta, rows[0].balance, type, ref, note]
  );
  return rows[0].balance;
}

export async function init() {
  await q(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      phone TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      balance BIGINT NOT NULL DEFAULT 0,
      is_banned BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS ledger (
      id BIGSERIAL PRIMARY KEY,
      user_id INT NOT NULL REFERENCES users(id),
      delta BIGINT NOT NULL,
      balance_after BIGINT NOT NULL,
      type TEXT NOT NULL,
      ref TEXT,
      note TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS rounds (
      id SERIAL PRIMARY KEY,
      status TEXT NOT NULL DEFAULT 'open',
      seed TEXT NOT NULL,
      seed_hash TEXT NOT NULL,
      opens_at TIMESTAMPTZ NOT NULL,
      locks_at TIMESTAMPTZ NOT NULL,
      ends_at TIMESTAMPTZ NOT NULL,
      red_total BIGINT NOT NULL DEFAULT 0,
      green_total BIGINT NOT NULL DEFAULT 0,
      lock_red BIGINT,
      lock_green BIGINT,
      snapshot_hash TEXT,
      winner TEXT,
      rake BIGINT,
      house_profit BIGINT,
      settled_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS bets (
      id BIGSERIAL PRIMARY KEY,
      round_id INT NOT NULL REFERENCES rounds(id),
      user_id INT NOT NULL REFERENCES users(id),
      side TEXT NOT NULL,
      amount BIGINT NOT NULL,
      payout BIGINT NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS deposits (
      id BIGSERIAL PRIMARY KEY,
      user_id INT NOT NULL REFERENCES users(id),
      amount BIGINT NOT NULL,
      utr TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS withdrawals (
      id BIGSERIAL PRIMARY KEY,
      user_id INT NOT NULL REFERENCES users(id),
      amount BIGINT NOT NULL,
      upi TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      note TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS audit (
      id BIGSERIAL PRIMARY KEY,
      admin_id INT,
      action TEXT NOT NULL,
      meta JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_bets_round ON bets(round_id);
    CREATE INDEX IF NOT EXISTS idx_ledger_user ON ledger(user_id, id DESC);
  `);

  const defaults = {
    site_name: 'Minority',
    payout_multiplier: '1.9',
    rake_pct: '0.03',
    house_seed: '1',
    bet_seconds: '30',
    lock_seconds: '5',
    reveal_seconds: '4',
    min_stake: '10',
    max_stake: '5000',
    signup_bonus: '20',
    upi_id: 'pay@upi',
    maintenance: '0'
  };
  for (const [k, v] of Object.entries(defaults)) {
    await q('INSERT INTO settings (key, value) VALUES ($1,$2) ON CONFLICT (key) DO NOTHING', [k, v]);
  }

  // house wallet: funds the one-sided-round seeding, keeps lone players winnable
  const { rows: h } = await q("SELECT id FROM users WHERE role = 'house' LIMIT 1");
  if (!h.length) {
    await q(
      "INSERT INTO users (phone, password_hash, role, balance) VALUES ('__house__', 'x', 'house', 100000000)"
    );
  }

  const { rows } = await q("SELECT id FROM users WHERE role = 'admin' LIMIT 1");
  if (!rows.length) {
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD || 'admin12345', 10);
    await q(
      "INSERT INTO users (phone, password_hash, role) VALUES ($1,$2,'admin') ON CONFLICT (phone) DO NOTHING",
      [process.env.ADMIN_EMAIL || 'admin@site.com', hash]
    );
    console.log('admin created:', process.env.ADMIN_EMAIL || 'admin@site.com');
  }
}

export async function settings() {
  const { rows } = await q('SELECT key, value FROM settings');
  const o = Object.fromEntries(rows.map(r => [r.key, r.value]));
  return {
    siteName: o.site_name,
    payout: parseFloat(o.payout_multiplier),
    rake: Math.min(0.1, Math.max(0.01, parseFloat(o.rake_pct))),
    houseSeed: parseFloat(o.house_seed),
    betMs: parseInt(o.bet_seconds) * 1000,
    lockMs: parseInt(o.lock_seconds) * 1000,
    revealMs: parseInt(o.reveal_seconds) * 1000,
    minStake: parseInt(o.min_stake),
    maxStake: parseInt(o.max_stake),
    signupBonus: parseInt(o.signup_bonus),
    upiId: o.upi_id,
    maintenance: o.maintenance === '1'
  };
}
