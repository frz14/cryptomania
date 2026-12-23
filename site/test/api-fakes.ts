// D1 and Durable Object SQL over node:sqlite, with the real migration.
import { readFileSync } from 'node:fs';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';

import type { Db, Sql } from '../src/deps.ts';

export function fakeSql(): Sql {
  const raw = new DatabaseSync(':memory:');
  return {
    exec(query, ...bindings) {
      const rows = raw.prepare(query).all(...bindings);
      return { toArray: () => rows };
    },
  };
}

export function fakeD1() {
  const raw = new DatabaseSync(':memory:');
  raw.exec(readFileSync(new URL('../migrations/0001_requests.sql', import.meta.url), 'utf8'));
  /** Statements containing this text fail, to stand in for a D1 outage or a crash before the write. */
  const broken = { match: '' };
  const db: Db = {
    prepare: (sql) => ({
      bind(...values) {
        const statement = () => {
          if (broken.match && sql.includes(broken.match)) throw new Error('D1 is down');
          return raw.prepare(sql);
        };
        const args = values as SQLInputValue[];
        return {
          run: async () => statement().run(...args),
          first: async <T>() => (statement().get(...args) ?? null) as T | null,
          all: async <T>() => ({ results: statement().all(...args) as T[] }),
        };
      },
    }),
  };
  return { db, broken, rows: () => raw.prepare('SELECT * FROM requests').all() };
}
