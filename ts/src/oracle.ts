// The oracle node: serves every pending request of one oracle. It keeps no state of its own, so it
// can be restarted at any point, or run twice: the program refuses a second Fulfill.
import { setTimeout as sleep } from 'node:timers/promises';

import type { Address, Base58EncodedBytes, RpcSubscriptions, Signature, SolanaRpcSubscriptionsApi, TransactionSigner } from '@solana/kit';

import {
  CALLBACK,
  PROGRAM_ID,
  REQUEST_LEN,
  callbackIx,
  computeUnitLimitIx,
  fetchOracle,
  findPendingRequests,
  findWaitingCallbacks,
  fulfillIx,
  programErrorCode,
  sendInstructions,
  type CryptomaniaRpc,
  type OracleAccount,
  type RequestAccount,
} from './sdk.ts';
import { SLOTS, type MerkleTable } from './vrf.ts';

export const MAX_CALLBACK_ATTEMPTS = 5;
const PARALLEL = { fulfill: 16, callback: 4 };
const MAX_RETRY_MS = 10_000; // short: the shortest timeout a request can have is about 20 s
const MAX_COMPUTE_UNITS = 1_400_000; // free without a priority fee, and consumers vary
const NOT_PENDING = 6005;
const SLOT_HASH_UNAVAILABLE = 6016;

export type Log = (event: string, fields?: Record<string, unknown>) => void;

export type OracleNodeDeps = {
  rpc: CryptomaniaRpc;
  rpcSubscriptions?: Pick<RpcSubscriptions<SolanaRpcSubscriptionsApi>, 'programNotifications'>;
  oracle: Address;
  payer: TransactionSigner;
  /** Every key that may still have pending requests, plus the next one. */
  tables: MerkleTable[];
  log: Log;
  // Optional hooks for a hosted node (site/src). Leaving them out changes nothing.
  /** What a pass found, before any job starts. */
  onScan?: (pending: Found[], waiting: Found[]) => void;
  /** After a Fulfill of ours confirms and before its callback, which may close the account. */
  onFulfilled?: (request: Address, signature: Signature) => Promise<void>;
  /** Requests not worth trying, such as ones too old to ever be fulfilled. */
  skip?: (request: RequestAccount) => boolean;
  /** How often a sent transaction is checked and rebroadcast; see sendInstructions. */
  confirmPollMs?: number;
};

type Found = { address: Address; request: RequestAccount };

const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const why = (error: unknown) => {
  const code = programErrorCode(error);
  const e = error as Error & { cause?: Error };
  return { code, error: e?.message ?? String(error), cause: e?.cause?.message };
};

/** What the operator should fix before it costs a penalty. */
export function keyWarnings(oracle: OracleAccount, tables: MerkleTable[]) {
  const held = (salt: Uint8Array, root: Uint8Array) => tables.some((t) => same(t.salt, salt) && same(t.root, root));
  const warnings: { event: string; root: string; nextSlot?: number }[] = [];
  if (!held(oracle.salt, oracle.root)) warnings.push({ event: 'current_key_not_loaded', root: hex(oracle.root) });
  if (oracle.pendingActivation !== 0n && !held(oracle.pendingSalt, oracle.pendingRoot)) {
    warnings.push({ event: 'pending_key_not_loaded', root: hex(oracle.pendingRoot) });
  }
  if (oracle.nextSlot >= SLOTS * 0.9 && oracle.pendingActivation === 0n) {
    warnings.push({ event: 'rotate_key_soon', root: hex(oracle.root), nextSlot: oracle.nextSlot });
  }
  return warnings;
}

export class OracleNode {
  #deps: OracleNodeDeps;
  #busy = new Map<string, Promise<void>>();
  #failed = new Map<string, { count: number; retryAt: number }>();
  #warned = new Set<string>();

  constructor(deps: OracleNodeDeps) {
    this.#deps = deps;
  }

  /**
   * One pass: starts a job for everything that needs one. Jobs are not awaited here, so one stuck
   * transaction cannot keep newer requests waiting past their deadlines.
   */
  async tick(): Promise<void> {
    const { rpc, oracle, tables } = this.#deps;
    const [account, pending, waiting] = await Promise.all([
      fetchOracle(rpc, oracle),
      findPendingRequests(rpc, oracle),
      findWaitingCallbacks(rpc, oracle),
    ]);
    if (!account) throw new Error(`oracle ${oracle} does not exist`);
    for (const { event, ...fields } of keyWarnings(account, tables)) this.#once(event, fields);

    const live = new Set([...pending.map((p) => `fulfill ${p.address}`), ...waiting.map((w) => `callback ${w.address}`)]);
    for (const id of this.#failed.keys()) if (!live.has(id)) this.#failed.delete(id);

    this.#deps.onScan?.(pending, waiting);
    const open = this.#deps.skip ? pending.filter((p) => !this.#deps.skip!(p.request)) : pending;
    open.sort((a, b) => Number(a.request.deadline - b.request.deadline));
    for (const p of open) this.#start('fulfill', p.address, () => this.#fulfill(p.address, p.request));
    for (const w of waiting) this.#start('callback', w.address, () => this.#callback(w.address, w.request));
  }

  /** Resolves once no job is running. */
  async settled(): Promise<void> {
    while (this.#busy.size) await Promise.all(this.#busy.values());
  }

  async run({ pollMs, signal }: { pollMs: number; signal: AbortSignal }): Promise<void> {
    let wake = new AbortController();
    const watching = this.#watch(signal, () => wake.abort());
    let failures = 0;
    while (!signal.aborted) {
      wake = new AbortController();
      try {
        await this.tick();
        failures = 0;
      } catch (error) {
        failures++;
        this.#deps.log('rpc_error', { attempt: failures, ...why(error) });
      }
      // While the RPC is failing, notifications do not shorten the backoff.
      const delay = failures ? Math.min(MAX_RETRY_MS, pollMs * 2 ** failures) : pollMs;
      const until = failures ? signal : AbortSignal.any([signal, wake.signal]);
      await sleep(delay, undefined, { signal: until }).catch(() => {});
    }
    await Promise.all([watching, this.settled()]);
  }

  /** Wakes the loop on account changes. Polling still runs, so a dead socket only adds delay. */
  async #watch(signal: AbortSignal, changed: () => void): Promise<void> {
    const { rpcSubscriptions, oracle, log } = this.#deps;
    if (!rpcSubscriptions) return;
    while (!signal.aborted) {
      try {
        const stream = await rpcSubscriptions
          .programNotifications(PROGRAM_ID, {
            commitment: 'confirmed',
            encoding: 'base64',
            filters: [
              { dataSize: BigInt(REQUEST_LEN) },
              { memcmp: { offset: 8n, bytes: oracle as string as Base58EncodedBytes, encoding: 'base58' } },
            ],
          })
          .subscribe({ abortSignal: signal });
        for await (const _ of stream) changed();
      } catch (error) {
        if (!signal.aborted) log('ws_error', why(error));
      }
      await sleep(5_000, undefined, { signal }).catch(() => {});
    }
  }

  #once(event: string, fields: Record<string, unknown>) {
    const id = `${event} ${fields.root}`;
    if (this.#warned.has(id)) return;
    this.#warned.add(id);
    this.#deps.log(event, fields);
  }

  #start(kind: 'fulfill' | 'callback', request: Address, job: () => Promise<void>) {
    const id = `${kind} ${request}`;
    const failed = this.#failed.get(id);
    if (this.#busy.has(id)) return;
    if (failed && Date.now() < failed.retryAt) return;
    // Anyone can list a callback that always reverts; it must not be retried for ever.
    if (kind === 'callback' && failed && failed.count >= MAX_CALLBACK_ATTEMPTS) return;
    if ([...this.#busy.keys()].filter((k) => k.startsWith(kind)).length >= PARALLEL[kind]) return;

    const run = job()
      .then(
        () => void this.#failed.delete(id),
        (error) => {
          const count = (failed?.count ?? 0) + 1;
          // Expected for a request made in the newest slot: its hash is readable from the next one.
          // A request more than about 512 slots old never gets it back, hence the growing pause.
          const tooSoon = kind === 'fulfill' && programErrorCode(error) === SLOT_HASH_UNAVAILABLE;
          const pause = Math.min(MAX_RETRY_MS, (tooSoon ? 200 : 500) * 2 ** count);
          this.#failed.set(id, { count, retryAt: Date.now() + pause });
          const gaveUp = kind === 'callback' && count >= MAX_CALLBACK_ATTEMPTS;
          const event = tooSoon ? 'slot_hash_unavailable' : gaveUp ? 'callback_gave_up' : `${kind}_failed`;
          this.#deps.log(event, { request, attempt: count, ...why(error) });
        },
      )
      .finally(() => this.#busy.delete(id));
    this.#busy.set(id, run);
  }

  // Fulfill always goes in a transaction of its own. Bundled with the callback, a consumer program
  // could revert the whole thing (to reject a result it dislikes), cancel after the deadline and
  // collect the penalty.
  async #fulfill(address: Address, request: RequestAccount): Promise<void> {
    const { rpc, payer, oracle, tables, log } = this.#deps;
    const table = tables.find((t) => same(t.salt, request.salt) && same(t.root, request.root));
    if (!table) return this.#once('no_key_for_request', { root: hex(request.root), request: address });
    const proof = table.prove(request.vrfSlot);
    let signature: Signature;
    try {
      signature = await sendInstructions(rpc, payer, [fulfillIx({ oracle, request: address, proof })], {
        pollMs: this.#deps.confirmPollMs,
      });
      log('fulfilled', { request: address, slot: request.vrfSlot, signature });
    } catch (error) {
      if (programErrorCode(error) !== NOT_PENDING) throw error;
      return log('already_settled', { request: address });
    }
    // A failed record must never hold back the callback.
    await this.#deps.onFulfilled?.(address, signature).catch((error) => log('record_failed', { request: address, ...why(error) }));
    if (request.callbackState === CALLBACK.waiting) {
      this.#start('callback', address, () => this.#callback(address, request));
    }
  }

  async #callback(address: Address, request: RequestAccount): Promise<void> {
    const { rpc, payer, log } = this.#deps;
    const signature = await sendInstructions(
      rpc,
      payer,
      [computeUnitLimitIx(MAX_COMPUTE_UNITS), await callbackIx(address, request)],
      { pollMs: this.#deps.confirmPollMs },
    );
    log('callback_done', { request: address, signature });
  }
}
