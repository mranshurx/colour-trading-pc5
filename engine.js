import crypto from 'node:crypto';
import { q, tx, move, settings } from './db.js';

let busy = false;

const sha = s => crypto.createHash('sha256').update(s).digest('hex');

export async function tick() {
  if (busy) return;
  busy = true;
  try {
    const cfg = await settings();
    if (cfg.maintenance) return;

    const { rows } = await q(
      "SELECT * FROM rounds WHERE status IN ('open','locked') ORDER BY id DESC LIMIT 1"
    );
    const now = Date.now();

    if (!rows.length) {
      const seed = crypto.randomBytes(32).toString('hex');
      const opens = new Date(now);
      const locks = new Date(now + cfg.betMs);
      const ends = new Date(now + cfg.betMs + cfg.lockMs + cfg.revealMs);
      await q(
        'INSERT INTO rounds (seed, seed_hash, opens_at, locks_at, ends_at) VALUES ($1,$2,$3,$4,$5)',
        [seed, sha(seed), opens, locks, ends]
      );
      return;
    }

    const r = rows[0];
    const endsAt = new Date(r.ends_at).getTime();
    const locksAt = new Date(r.locks_at).getTime();

    if (r.status === 'open' && now >= locksAt) {
      // freeze the pool and commit a verifiable snapshot of it
      await tx(async c => {
        const { rows: cur } = await c.query('SELECT * FROM rounds WHERE id = $1 FOR UPDATE', [r.id]);
        if (cur[0].status !== 'open') return;
        const red = Number(cur[0].red_total);
        const green = Number(cur[0].green_total);
        const snap = sha(cur[0].seed + '|' + red + '|' + green);
        await c.query(
          "UPDATE rounds SET status='locked', lock_red=$2, lock_green=$3, snapshot_hash=$4 WHERE id=$1",
          [r.id, red, green, snap]
        );
      });
      return;
    }

    if (r.status === 'locked' && now >= endsAt) {
      await settle(r.id, cfg);
    }
  } catch (e) {
    console.error('tick', e.message);
  } finally {
    busy = false;
  }
}

async function settle(roundId, cfg) {
  await tx(async c => {
    const { rows } = await c.query('SELECT * FROM rounds WHERE id = $1 FOR UPDATE', [roundId]);
    const r = rows[0];
    if (!r || r.status !== 'locked') return;

    const red = Number(r.lock_red);
    const green = Number(r.lock_green);
    const pool = red + green;

    let winner = null;
    let payoutTotal = 0;

    if (red !== green) {
      winner = red < green ? 'red' : 'green';
      const { rows: bets } = await c.query(
        'SELECT * FROM bets WHERE round_id = $1 AND side = $2',
        [roundId, winner]
      );
      for (const b of bets) {
        const payout = Math.floor(Number(b.amount) * cfg.payout);
        payoutTotal += payout;
        await c.query('UPDATE bets SET payout = $2 WHERE id = $1', [b.id, payout]);
        await move(c, b.user_id, payout, 'bet_win', String(roundId));
      }
    } else {
      // exact tie: refund everyone
      const { rows: bets } = await c.query('SELECT * FROM bets WHERE round_id = $1', [roundId]);
      for (const b of bets) {
        payoutTotal += Number(b.amount);
        await move(c, b.user_id, Number(b.amount), 'bet_refund', String(roundId));
      }
    }

    await c.query(
      "UPDATE rounds SET status='settled', winner=$2, house_profit=$3, settled_at=NOW() WHERE id=$1",
      [roundId, winner || 'void', pool - payoutTotal]
    );
  });
}

export function startEngine() {
  setInterval(tick, 500);
  tick();
}
