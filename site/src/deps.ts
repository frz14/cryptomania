// The two storage surfaces the node uses, narrowed so tests can run them on node:sqlite.

/** The part of D1 used by store.ts. */
export type Db = {
  prepare(sql: string): { bind(...values: unknown[]): Statement };
};
export type Statement = {
  run(): Promise<unknown>;
  first<T>(): Promise<T | null>;
  all<T>(): Promise<{ results: T[] }>;
};

/** The part of a Durable Object's SQL storage used by host.ts and limits.ts. It is synchronous. */
export type Sql = {
  exec(query: string, ...bindings: (string | number)[]): { toArray(): Record<string, unknown>[] };
};
