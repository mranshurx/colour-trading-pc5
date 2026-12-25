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
      const t = now;
      await q(
        'INSERT INTO rounds (seed, seed_hash, opens_at, locks_at, ends_at) VALUES ($1,$2,$3,$4,$5)',
        [seed, sha(seed), new Date(t), new Date(t + cfg.betMs), new Date(t + cfg.betMs + cfg.lockMs + cfg.revealMs)]
      );
      return;
    }

    const r = rows[0];
    if (r.status === 'open' && now >= new Date(r.locks_at).getTime()) {
      await lockRound(r.id, cfg);
      return;
    }
    if (r.status === 'locked' && now >= new Date(r.ends_at).getTime()) {
      await settle(r.id, cfg);
    }
  } catch (e) {
    console.error('tick', e.message);
  } finally {
    busy = false;
  }
}

async function lockRound(roundId, cfg) {
  await tx(async c => {
    const { rows } = await c.query('SELECT * FROM rounds WHERE id = $1 FOR UPDATE', [roundId]);
    const r = rows[0];
    if (!r || r.status !== 'open') return;

    let red = Number(r.red_total);
    let green = Number(r.green_total);

    // if exactly one side has money, back the empty side so the lone player is the minority
    if (cfg.houseSeed > 0 && (red === 0) !== (green === 0)) {
      const { rows: hu } = await c.query("SELECT id FROM users WHERE role = 'house' LIMIT 1");
      if (hu.length) {
        const filled = red || green;
        const side = red ? 'green' : 'red';
        const amt = Math.ceil(filled * 1.15);
        await move(c, hu[0].id, -amt, 'house_seed', String(roundId), side);
        await c.query(
          'INSERT INTO bets (round_id, user_id, side, amount) VALUES ($1,$2,$3,$4)',
          [roundId, hu[0].id, side, amt]
        );
        await c.query(
          `UPDATE rounds SET red_total = red_total + $2, green_total = green_total + $3 WHERE id = $1`,
          [roundId, side === 'red' ? amt : 0, side === 'green' ? amt : 0]
        );
        red = red + (side === 'red' ? amt : 0);
        green = green + (side === 'green' ? amt : 0);
      }
    }

    const snap = sha(r.seed + '|' + red + '|' + green);
    await c.query(
      "UPDATE rounds SET status='locked', lock_red=$2, lock_green=$3, snapshot_hash=$4 WHERE id=$1",
      [roundId, red, green, snap]
    );
  });
}

async function settle(roundId, cfg) {
  await tx(async c => {
    const { rows } = await c.query('SELECT * FROM rounds WHERE id = $1 FOR UPDATE', [roundId]);
    const r = rows[0];
    if (!r || r.status !== 'locked') return;

    const red = Number(r.lock_red);
    const green = Number(r.lock_green);
    const pool = red + green;

    // ---- the guarantee ----
    const rake = Math.ceil(pool * cfg.rake);
    const cap = Math.max(0, pool - rake);
    const safeMax = 2 * (1 - cfg.rake);
    const mult = Math.min(cfg.payout, safeMax);

    let winner = null;
    let payoutTotal = 0;

    if (pool > 0) {
      winner = red === green
        ? (parseInt(sha(r.seed + ':tie').slice(0, 2), 16) % 2 ? 'red' : 'green')
        : (red < green ? 'red' : 'green');

      const { rows: bets } = await c.query(
        'SELECT * FROM bets WHERE round_id = $1 AND side = $2', [roundId, winner]
      );

      let raw = 0;
      for (const b of bets) raw += Math.floor(Number(b.amount) * mult);
      const scale = raw > cap && raw > 0 ? cap / raw : 1;

      for (const b of bets) {
        const payout = Math.floor(Number(b.amount) * mult * scale);
        if (payout <= 0) continue;
        payoutTotal += payout;
        await c.query('UPDATE bets SET payout = $2 WHERE id = $1', [b.id, payout]);
        await move(c, b.user_id, payout, 'bet_win', String(roundId));
      }
    }

    const houseProfit = pool - payoutTotal;
    if (houseProfit < rake) console.error(`floor breach round ${roundId}: kept ${houseProfit}, rake ${rake}`);

    await c.query(
      "UPDATE rounds SET status='settled', winner=$2, rake=$3, house_profit=$4, settled_at=NOW() WHERE id=$1",
      [roundId, winner || 'void', rake, houseProfit]
    );
  });
}

export function startEngine() {
  setInterval(tick, 500);
  tick();
}
