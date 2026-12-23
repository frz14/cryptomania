// Who may do what, and how often: a gap per caller and a total per UTC day. Kept in the Durable
// Object's SQLite, so a restart cannot reset them, and synchronous, so two calls cannot both pass.
import type { Sql } from './deps.ts';

const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);

export function createLimits(sql: Sql, now: () => number) {
  sql.exec('CREATE TABLE IF NOT EXISTS gate (who TEXT PRIMARY KEY, until INTEGER NOT NULL)');
  sql.exec('CREATE TABLE IF NOT EXISTS budget (day TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, kind))');

  /** Seconds until `who` may do `kind`; 0 means now. */
  function wait(kind: string, who: string, perDay: number): number {
    const t = now();
    const [gate] = sql.exec('SELECT until FROM gate WHERE who = ?', `${kind} ${who}`).toArray();
    if (gate && Number(gate.until) > t) return Math.ceil((Number(gate.until) - t) / 1000);
    const [used] = sql.exec('SELECT n FROM budget WHERE day = ? AND kind = ?', day(t), kind).toArray();
    if (used && Number(used.n) >= perDay) return Math.ceil((86_400_000 - (t % 86_400_000)) / 1000);
    return 0;
  }

  return {
    wait,
    /** Like `wait`, and counts the use when it is allowed. */
    take(kind: string, who: string, gapMs: number, perDay: number): number {
      const seconds = wait(kind, who, perDay);
      if (seconds) return seconds;
      const t = now();
      sql.exec('DELETE FROM gate WHERE until <= ?', t);
      sql.exec('INSERT OR REPLACE INTO gate (who, until) VALUES (?, ?)', `${kind} ${who}`, t + gapMs);
      sql.exec('INSERT INTO budget (day, kind, n) VALUES (?, ?, 1) ON CONFLICT (day, kind) DO UPDATE SET n = n + 1', day(t), kind);
      return 0;
    },
  };
}
