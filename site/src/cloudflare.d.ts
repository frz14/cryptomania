// Just enough of the Workers runtime for `npm run check`, instead of the full generated types.
declare module 'cloudflare:workers' {
  export class DurableObject<Env = unknown> {
    protected ctx: DurableObjectState;
    protected env: Env;
  }
}
interface DurableObjectState {
  storage: {
    sql: import('./deps.ts').Sql;
    getAlarm(): Promise<number | null>;
    setAlarm(time: number): Promise<void>;
  };
  waitUntil(promise: Promise<unknown>): void;
}
interface DurableObjectNamespace<T> {
  idFromName(name: string): unknown;
  get(id: unknown): T;
}
