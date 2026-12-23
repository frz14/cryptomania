// The Worker: /api/* and the cron. The pages in ../public are served as assets. All node work runs in
// one Durable Object, which wakes by WebSocket push, a 20 s alarm and the minute cron.
import { DurableObject } from 'cloudflare:workers';

import { address, createKeyPairSignerFromBytes } from '../../ts/src/kit.ts';
import { MerkleTable } from '../../ts/src/vrf.ts';
import { handleApi, redact } from './api.ts';
import type { Db } from './deps.ts';
import { OracleHost, createRpc } from './host.ts';

type Env = {
  ORACLE: DurableObjectNamespace<OracleDO>;
  DB: Db;
  ORACLE_ADDRESS: string;
  // Secrets
  RPC_URL: string;
  WS_URL?: string;
  ORACLE_SEED: string; // base64 of the 32-byte seed file
  ORACLE_PAYER: string; // a Solana CLI keypair file (JSON array)
  DEMO_PAYER: string;
};

const ALARM_MS = 20_000;
const SOCKET_MS = 9 * 60_000; // Helius drops a quiet socket at 10 minutes
// A request has no readable slot hash for a slot or so: answering sooner only wastes a send.
const SETTLE_MS = 600;

function logger(env: Env) {
  return (event: string, fields: Record<string, unknown> = {}) => {
    const line = JSON.stringify({ event, ...fields }, (_, v) => (typeof v === 'bigint' ? v.toString() : v));
    console.log(redact(line, [env.RPC_URL, env.WS_URL]));
  };
}

export class OracleDO extends DurableObject<Env> {
  #host?: Promise<OracleHost>;
  #socket?: WebSocket;
  #socketAt = 0;

  #ready(): Promise<OracleHost> {
    return (this.#host ??= this.#build().catch((error) => {
      this.#host = undefined;
      throw error;
    }));
  }

  async #build(): Promise<OracleHost> {
    const env = this.env;
    for (const name of ['RPC_URL', 'ORACLE_SEED', 'ORACLE_PAYER', 'DEMO_PAYER', 'ORACLE_ADDRESS'] as const) {
      if (!env[name]) throw new Error(`${name} is not set`);
    }
    // Parser errors can quote their input, so they are replaced.
    const signer = async (name: 'ORACLE_PAYER' | 'DEMO_PAYER') => {
      try {
        return await createKeyPairSignerFromBytes(Uint8Array.from(JSON.parse(env[name])));
      } catch {
        throw new Error(`${name} is not a keypair file`);
      }
    };
    const host = new OracleHost({
      rpc: createRpc(env.RPC_URL),
      oracle: address(env.ORACLE_ADDRESS),
      payer: await signer('ORACLE_PAYER'),
      demo: await signer('DEMO_PAYER'),
      table: () => MerkleTable.fromSeed(Uint8Array.from(atob(env.ORACLE_SEED.trim()), (c) => c.charCodeAt(0))),
      db: env.DB,
      sql: this.ctx.storage.sql,
      log: logger(env),
    });
    await this.#arm();
    return host;
  }

  async #arm() {
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(Date.now() + ALARM_MS);
  }

  /** Runs a pass, waiting for it at most `waitMs` so a slow transaction cannot delay the next alarm. */
  #tick(host: OracleHost, waitMs = 25_000): Promise<unknown> {
    const run = host.tick().catch((error) => logger(this.env)('tick_failed', { error: (error as Error).message }));
    this.ctx.waitUntil(run);
    return Promise.race([run, new Promise((r) => setTimeout(r, waitMs))]);
  }

  /** A pass for a request that has only just landed. */
  #soon(host: OracleHost) {
    this.ctx.waitUntil(new Promise((r) => setTimeout(r, SETTLE_MS)).then(() => this.#tick(host)));
  }

  /** A push from the oracle account wakes the node within a second or two; the alarm covers a dead socket. */
  #watch(host: OracleHost) {
    const url = this.env.WS_URL;
    if (!url) return;
    if (this.#socket && this.#socket.readyState < 2 && Date.now() - this.#socketAt < SOCKET_MS) return;
    const old = this.#socket;
    this.#socket = undefined;
    old?.close();
    try {
      const socket = new WebSocket(url);
      socket.addEventListener('open', () => socket.send(host.subscription()));
      socket.addEventListener('message', (event) => {
        if (host.noticed(String(event.data))) this.#soon(host);
      });
      const gone = () => {
        if (this.#socket === socket) this.#socket = undefined;
      };
      socket.addEventListener('close', gone);
      socket.addEventListener('error', gone);
      this.#socket = socket;
      this.#socketAt = Date.now();
    } catch {
      logger(this.env)('ws_failed');
    }
  }

  async alarm() {
    // Set first: a failing pass must not end the loop.
    await this.ctx.storage.setAlarm(Date.now() + ALARM_MS);
    const host = await this.#ready();
    this.#watch(host);
    await this.#tick(host, 15_000);
  }

  /** The cron: restarts the alarm loop if it ever stopped, and takes back demo rent. */
  async wake() {
    const host = await this.#ready();
    await this.#arm();
    this.#watch(host);
    if (Date.now() - (host.lastTickAt ?? 0) > 60_000) await this.#tick(host);
    await host.closeDue();
  }

  async stats() {
    return (await this.#ready()).stats();
  }
  async list(limit: number) {
    return (await this.#ready()).list(limit);
  }
  async one(request: string, ip: string) {
    return (await this.#ready()).one(request, ip);
  }
  async roll(ip: string) {
    const host = await this.#ready();
    const reply = await host.roll(ip);
    if (reply.wake) this.#soon(host);
    return reply;
  }
  async poke(request: string, ip: string) {
    const host = await this.#ready();
    const reply = await host.poke(request, ip);
    if (reply.wake) this.#soon(host);
    return reply;
  }
}

const oracleNode = (env: Env) => env.ORACLE.get(env.ORACLE.idFromName('devnet'));

export default {
  fetch(request: Request, env: Env) {
    const node = oracleNode(env);
    return handleApi(
      request,
      {
        stats: () => node.stats(),
        list: (limit) => node.list(limit),
        one: (id, ip) => node.one(id, ip),
        roll: (ip) => node.roll(ip),
        poke: (id, ip) => node.poke(id, ip),
      },
      logger(env),
    );
  },

  async scheduled(_event: unknown, env: Env) {
    await oracleNode(env).wake();
  },
};
