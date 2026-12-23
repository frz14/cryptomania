// The request history in D1 (../migrations). Every write is safe to repeat.
import type { Db } from './deps.ts';

export type Row = {
  request: string;
  requester: string;
  status: 'pending' | 'fulfilled' | 'cancelled';
  demo: number;
  closed: number;
  created_ms: number;
  requested_slot: number | null;
  vrf_slot: number | null;
  salt: string | null;
  root: string | null;
  slot_hash: string | null;
  proof: string | null;
  randomness: string | null;
  fulfill_signature: string | null;
  answer_ms: number | null;
  fulfilled_ms: number | null;
};

type Seen = { request: string; requester: string; demo: boolean; requestedSlot: number | null; vrfSlot: number | null; now: number };

/**
 * A pending request. A roll writes this before it sends, with no slots yet. A different landing slot
 * at the same address means it was closed and made again, so the old answer is cleared.
 */
export const seen = (db: Db, r: Seen) =>
  db
    .prepare(
      `INSERT INTO requests (request, requester, status, demo, created_ms, requested_slot, vrf_slot)
       VALUES (?, ?, 'pending', ?, ?, ?, ?)
       ON CONFLICT (request) DO UPDATE SET status = 'pending', closed = 0,
         requested_slot = excluded.requested_slot, vrf_slot = excluded.vrf_slot,
         created_ms = CASE WHEN requests.requested_slot IS NULL THEN requests.created_ms ELSE excluded.created_ms END,
         salt = NULL, root = NULL, slot_hash = NULL, proof = NULL, randomness = NULL,
         fulfill_signature = NULL, answer_ms = NULL, fulfilled_ms = NULL
       WHERE excluded.requested_slot IS NOT NULL AND requests.requested_slot IS NOT excluded.requested_slot`,
    )
    .bind(r.request, r.requester, r.demo ? 1 : 0, r.now, r.requestedSlot, r.vrfSlot)
    .run();

type Fulfilled = Seen & {
  salt: string;
  root: string;
  slotHash: string;
  proof: string | null;
  randomness: string;
  signature: string | null;
  answerMs: number | null;
};

/**
 * Written once per request, so a replay cannot blank a signature. One exception: reconcile can get
 * there first from the account alone, and the node's own record then adds the signature and time.
 */
export const fulfilled = (db: Db, r: Fulfilled) =>
  db
    .prepare(
      `INSERT INTO requests (request, requester, status, demo, created_ms, requested_slot, vrf_slot,
         salt, root, slot_hash, proof, randomness, fulfill_signature, answer_ms, fulfilled_ms)
       VALUES (?, ?, 'fulfilled', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (request) DO UPDATE SET status = 'fulfilled', closed = 0,
         requested_slot = excluded.requested_slot, vrf_slot = excluded.vrf_slot, salt = excluded.salt,
         root = excluded.root, slot_hash = excluded.slot_hash, proof = excluded.proof,
         randomness = excluded.randomness, fulfill_signature = excluded.fulfill_signature,
         answer_ms = excluded.answer_ms, fulfilled_ms = excluded.fulfilled_ms
       WHERE requests.status != 'fulfilled' OR requests.requested_slot IS NOT excluded.requested_slot
         OR (requests.fulfill_signature IS NULL AND excluded.fulfill_signature IS NOT NULL)`,
    )
    .bind(
      r.request, r.requester, r.demo ? 1 : 0, r.now, r.requestedSlot, r.vrfSlot,
      r.salt, r.root, r.slotHash, r.proof, r.randomness, r.signature, r.answerMs, r.now,
    )
    .run();

export const cancelled = (db: Db, request: string) =>
  db.prepare(`UPDATE requests SET status = 'cancelled' WHERE request = ? AND status = 'pending'`).bind(request).run();

/** Forgets a pending request that never reached the chain, or left it unanswered. */
export const drop = (db: Db, request: string) =>
  db.prepare(`DELETE FROM requests WHERE request = ? AND status = 'pending'`).bind(request).run();

export const get = (db: Db, request: string) => db.prepare('SELECT * FROM requests WHERE request = ?').bind(request).first<Row>();

export const list = async (db: Db, limit: number) =>
  (await db.prepare('SELECT * FROM requests ORDER BY created_ms DESC LIMIT ?').bind(limit).all<Row>()).results;

export const pendingRows = async (db: Db, limit: number) =>
  (
    await db
      .prepare(`SELECT request, created_ms FROM requests WHERE status = 'pending' ORDER BY created_ms DESC LIMIT ?`)
      .bind(limit)
      .all<Pick<Row, 'request' | 'created_ms'>>()
  ).results;

/** Answered demo rolls whose rent has not been taken back yet. */
export const closable = async (db: Db, before: number, limit: number) =>
  (
    await db
      .prepare(
        `SELECT request FROM requests WHERE demo = 1 AND closed = 0 AND status = 'fulfilled' AND fulfilled_ms < ?
         ORDER BY fulfilled_ms LIMIT ?`,
      )
      .bind(before, limit)
      .all<Pick<Row, 'request'>>()
  ).results;

export const closed = (db: Db, request: string) =>
  db.prepare('UPDATE requests SET closed = 1 WHERE request = ?').bind(request).run();

export async function summary(db: Db, since: number) {
  const count = await db.prepare('SELECT COUNT(*) AS n FROM requests WHERE fulfilled_ms > ?').bind(since).first<{ n: number }>();
  const { results } = await db
    .prepare('SELECT answer_ms FROM requests WHERE answer_ms IS NOT NULL ORDER BY fulfilled_ms DESC LIMIT ?')
    .bind(100)
    .all<{ answer_ms: number }>();
  const times = results.map((r) => r.answer_ms).sort((a, b) => a - b);
  const mid = times.length >> 1;
  const median = !times.length ? null : times.length % 2 ? times[mid] : Math.round((times[mid - 1] + times[mid]) / 2);
  return { answered24h: count?.n ?? 0, medianAnswerMs: median };
}
