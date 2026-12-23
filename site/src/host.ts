// The hosted oracle node. It drives ts/src/oracle.ts from a Durable Object, records what gets
// answered in D1 and sends the free demo roll. No Cloudflare imports, so tests run it on LiteSVM.
//
// RPC credits are the thing to watch: an idle pass reads one account (1 credit). The node's full
// scan (two getProgramAccounts, about 21 credits) runs only when that account shows something new,
// or something is still unanswered.
import { OracleNode, type Log } from '../../ts/src/oracle.ts';
import {
  CALLBACK,
  ORACLE_LEN,
  PROGRAM_ID,
  REQUEST_LEN,
  STATUS,
  closeIx,
  decodeOracle,
  decodeRequest,
  prepareRequest,
  programErrorCode,
  sendInstructions,
  type CryptomaniaRpc,
  type OracleAccount,
  type RequestAccount,
} from '../../ts/src/sdk.ts';
import {
  SOLANA_ERROR__RPC__TRANSPORT_HTTP_ERROR,
  createDefaultRpcTransport,
  createSolanaRpcFromTransport,
  getBase64Encoder,
  isAddress,
  isSolanaError,
  type Address,
  type RpcTransport,
  type Signature,
  type TransactionSigner,
} from '../../ts/src/kit.ts';
import { SLOTS, type MerkleTable } from '../../ts/src/vrf.ts';
import { fail, ok, type Reply } from './api.ts';
import type { Db, Sql } from './deps.ts';
import { createLimits } from './limits.ts';
import * as store from './store.ts';

/** Solana's nominal slot time: an answer time is (answer slot - request slot) times this. */
export const SLOT_MS = 400;
export const MIN_DEMO_LAMPORTS = 50_000_000n;
export const ROLL_GAP_MS = 15_000;
export const ROLLS_PER_DAY = 300;
/** Chain reads that strangers can cause (poke, and looking up an unknown request). */
const LOOKUP_GAP_MS = 1_000;
const LOOKUPS_PER_DAY = 5_000;
export const CLOSE_AFTER_MS = 5 * 60_000; // long enough to run /verify or `cli verify` on the account
const NEVER_LANDED_MS = 2 * 60_000; // well past a blockhash's life
export const ONLINE_MS = 3 * 60_000;
const HASH_WINDOW = 512n; // slots a request's slot hash stays readable; after that only Cancel settles it
const RESCAN_MS = 10 * 60_000;
const STUCK_AFTER = 6; // scans without an answer before backing off
const STUCK_MS = 5 * 60_000;
const EXPECT_MS = 60_000;
const STATS_MS = 10_000;
const CONFIRM_POLL_MS = 700;
const STATUS_NAMES = ['pending', 'fulfilled', 'cancelled'] as const;

const timeout = () => ({ abortSignal: AbortSignal.timeout(15_000) });
const pause = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const hex = (b: ArrayLike<number>) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const bytes = (base64: string) => new Uint8Array(getBase64Encoder().encode(base64));
const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
const tooMany = (seconds: number) =>
  fail(429, 'rate_limited', seconds > 90 ? "Today's limit is used up. It resets at 00:00 UTC." : `Try again in ${seconds} s.`, seconds);
const UNKNOWN = 'No request of this oracle is at that address on devnet.';

/** An RPC that waits out 429s: Helius's free plan allows 10 requests, and 1 send, a second. */
export function createRpc(url: string, sleep = pause): CryptomaniaRpc {
  const base = createDefaultRpcTransport({ url });
  const transport = (async (args: Parameters<RpcTransport>[0]) => {
    for (let attempt = 0; ; attempt++) {
      try {
        return await base(args);
      } catch (error) {
        const busy = isSolanaError(error, SOLANA_ERROR__RPC__TRANSPORT_HTTP_ERROR) && error.context.statusCode === 429;
        // A rebroadcast is dropped instead: the confirm loop sends it again anyway.
        const rebroadcast = (args.payload as { params?: [unknown, { skipPreflight?: boolean }?] }).params?.[1]?.skipPreflight;
        if (!busy || rebroadcast || attempt >= 4) throw error;
        await sleep(250 * 2 ** attempt);
      }
    }
  }) as RpcTransport;
  return createSolanaRpcFromTransport(transport) as CryptomaniaRpc;
}

export type HostDeps = {
  rpc: CryptomaniaRpc;
  oracle: Address;
  payer: TransactionSigner;
  demo: TransactionSigner;
  /** Builds the oracle's key. Takes seconds, so it is called on first need. */
  table: () => MerkleTable;
  db: Db;
  sql: Sql;
  log: Log;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  confirmPollMs?: number;
};

type Found = { address: Address; request: RequestAccount };
type OracleState = { account: OracleAccount; lamports: bigint; slot: bigint; at: number };

export class OracleHost {
  #deps: HostDeps;
  #now: () => number;
  #sleep: (ms: number) => Promise<void>;
  #pollMs: number;
  #limits: ReturnType<typeof createLimits>;
  #table?: MerkleTable;
  #node?: OracleNode;
  #state?: OracleState;
  #found: Found[] = [];
  /** Jobs the last scan saw and no log has reported done. */
  #todo = new Set<string>();
  #gaveUp = new Set<string>();
  #attempts = 0;
  #scanned = { requests: -1n, cancelled: -1n };
  #scannedAt = 0;
  /** The request count a push reported, which this RPC node may not show yet. */
  #wanted = 0n;
  /** Requests known to exist (a roll, a poke) that no scan has shown yet. */
  #expect = new Map<string, number>();
  #running: Promise<void> = Promise.resolve();
  #queued?: Promise<void>;
  #unknown = new Map<string, number>();
  #stats?: { at: number; reply: Reply };
  #balance?: { at: number; lamports: bigint };
  /** The oracle account's rent-exempt minimum; the rest of its balance is stake. Differs by cluster. */
  #rent?: bigint;

  constructor(deps: HostDeps) {
    this.#deps = deps;
    this.#now = deps.now ?? Date.now;
    this.#sleep = deps.sleep ?? pause;
    this.#pollMs = deps.confirmPollMs ?? CONFIRM_POLL_MS;
    this.#limits = createLimits(deps.sql, this.#now);
    deps.sql.exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)');
  }

  get lastTickAt(): number | null {
    const [row] = this.#deps.sql.exec(`SELECT v FROM meta WHERE k = 'beat'`).toArray();
    return row ? Number(row.v) : null;
  }

  // ── serving ───────────────────────────────────────────────────────────

  /** Answers everything outstanding, retrying a few times with growing pauses. Safe to call at any time. */
  async tick(): Promise<void> {
    for (let attempt = 0; ; attempt++) {
      await this.#scan();
      await this.#node?.settled();
      const unfinished =
        this.#expect.size > 0 || this.#wanted > this.#scanned.requests || (this.#todo.size > 0 && this.#attempts < STUCK_AFTER);
      if (!unfinished || attempt >= 5) return;
      await this.#sleep(400 * 2 ** attempt);
    }
  }

  /** One pass running and at most one waiting, so a burst of triggers costs two reads, not twenty. */
  #scan(): Promise<void> {
    if (this.#queued) return this.#queued;
    const next = this.#running.then(() => {
      this.#queued = undefined;
      return this.#pass();
    });
    this.#running = next.catch(() => {});
    return (this.#queued = next);
  }

  async #pass(): Promise<void> {
    const { account } = await this.#readOracle();
    const now = this.#now();
    this.#deps.sql.exec(`INSERT OR REPLACE INTO meta (k, v) VALUES ('beat', ?)`, now);
    for (const [request, until] of this.#expect) if (now > until) this.#expect.delete(request);
    const due =
      account.totalRequests > this.#scanned.requests ||
      account.totalCancelled > this.#scanned.cancelled ||
      this.#wanted > this.#scanned.requests ||
      this.#expect.size > 0 ||
      (this.#todo.size > 0 && (this.#attempts < STUCK_AFTER || now - this.#scannedAt >= STUCK_MS)) ||
      now - this.#scannedAt >= RESCAN_MS;
    if (!due) return;

    const node = this.#getNode();
    this.#attempts++;
    await node.tick();
    this.#scanned = { requests: account.totalRequests, cancelled: account.totalCancelled };
    this.#scannedAt = now;
    for (const p of this.#found) this.#expect.delete(p.address);
    await this.#recordPending(this.#found);
    await this.#reconcile(this.#found);
  }

  #getTable(): MerkleTable {
    return (this.#table ??= this.#deps.table());
  }

  #getNode(): OracleNode {
    const { rpc, oracle, payer } = this.#deps;
    return (this.#node ??= new OracleNode({
      rpc,
      oracle,
      payer,
      tables: [this.#getTable()],
      log: this.#log,
      confirmPollMs: this.#pollMs,
      skip: (q) => this.#expired(q),
      onScan: (pending, waiting) => this.#onScan(pending, waiting),
      onFulfilled: (request, signature) => this.#recordFulfilled(request, signature),
    }));
  }

  #expired(q: RequestAccount) {
    return q.requestedAt + HASH_WINDOW < this.#state!.slot;
  }

  #onScan(pending: Found[], waiting: Found[]) {
    this.#found = pending;
    const todo = new Set<string>();
    for (const p of pending) {
      if (this.#expired(p.request)) continue;
      todo.add(`fulfill ${p.address}`);
      if (p.request.callbackState === CALLBACK.waiting) todo.add(`callback ${p.address}`);
    }
    for (const w of waiting) if (!this.#gaveUp.has(w.address)) todo.add(`callback ${w.address}`);
    // The account counts more pending requests than the scan returned: the RPC is behind.
    if (BigInt(pending.length) < this.#state!.account.pendingCount) todo.add('behind');
    this.#todo = todo;
  }

  #log: Log = (event, fields = {}) => {
    const request = String(fields.request);
    if (event === 'fulfilled' || event === 'already_settled') {
      this.#todo.delete(`fulfill ${request}`);
      this.#expect.delete(request);
    }
    if (event === 'no_key_for_request') this.#todo.delete(`fulfill ${request}`);
    if (event === 'callback_done' || event === 'callback_gave_up') this.#todo.delete(`callback ${request}`);
    if (event === 'callback_gave_up') this.#gaveUp.add(request);
    // The answer is on chain but not in the history: scan again so reconcile writes it.
    if (event === 'record_failed') this.#todo.add('record');
    if (event === 'fulfilled' || event === 'already_settled' || event === 'callback_done') this.#attempts = 0;
    this.#deps.log(event, fields);
  };

  /** The WebSocket subscription that wakes the node. */
  subscription(): string {
    return JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'accountSubscribe',
      params: [this.#deps.oracle, { encoding: 'base64', commitment: 'confirmed' }],
    });
  }

  /** Reads a push about the oracle account. Only a hint to look now: nothing is decided from it. */
  noticed(message: string): boolean {
    try {
      const value = JSON.parse(message)?.params?.result?.value;
      if (value?.owner !== PROGRAM_ID) return false;
      const account = decodeOracle(bytes(value.data[0]));
      if (account.totalRequests > this.#wanted) this.#wanted = account.totalRequests;
      return account.totalRequests > this.#scanned.requests || account.totalCancelled > this.#scanned.cancelled;
    } catch {
      return false;
    }
  }

  // ── chain reads ───────────────────────────────────────────────────────

  async #readOracle(): Promise<OracleState> {
    const { context, value } = await this.#deps.rpc
      .getAccountInfo(this.#deps.oracle, { encoding: 'base64', commitment: 'confirmed' })
      .send(timeout());
    if (!value || value.owner !== PROGRAM_ID) throw new Error('the oracle account is missing');
    const account = decodeOracle(bytes(value.data[0]));
    return (this.#state = { account, lamports: value.lamports, slot: context.slot, at: this.#now() });
  }

  /** A request of our oracle, or null if the address holds anything else. Throws only if the RPC fails. */
  async #chainRequest(request: string): Promise<RequestAccount | null> {
    const { value } = await this.#deps.rpc
      .getAccountInfo(request as Address, { encoding: 'base64', commitment: 'confirmed' })
      .send(timeout());
    if (!value || value.owner !== PROGRAM_ID) return null;
    const data = bytes(value.data[0]);
    if (data.length !== REQUEST_LEN) return null;
    const q = decodeRequest(data);
    return q.oracle === this.#deps.oracle ? q : null;
  }

  /** The slot's opening, for answered requests only: before that it is the oracle's secret. */
  #proof(q: RequestAccount): string | null {
    if (q.status !== STATUS.fulfilled) return null;
    const table = this.#getTable();
    return same(table.salt, q.salt) && same(table.root, q.root) ? hex(table.prove(q.vrfSlot)) : null;
  }

  // ── history ───────────────────────────────────────────────────────────

  async #recordPending(found: Found[]) {
    const { db, demo, log } = this.#deps;
    for (const { address: request, request: q } of found) {
      try {
        await store.seen(db, {
          request,
          requester: q.requester,
          demo: q.requester === demo.address,
          requestedSlot: Number(q.requestedAt),
          vrfSlot: q.vrfSlot,
          now: this.#now(),
        });
      } catch (error) {
        log('record_failed', { request, error: (error as Error).message });
      }
    }
  }

  async #recordFulfilled(request: string, signature: Signature | null) {
    const { rpc, db, demo } = this.#deps;
    let q = await this.#chainRequest(request);
    // The read can land on an RPC node that is a moment behind the confirmation.
    for (let i = 0; signature && q?.status === STATUS.pending && i < 3; i++) {
      await this.#sleep(300);
      q = await this.#chainRequest(request);
    }
    if (!q || q.status !== STATUS.fulfilled) return;
    let answerMs: number | null = null;
    if (signature) {
      const { value } = await rpc.getSignatureStatuses([signature]).send(timeout());
      if (value[0]) answerMs = Number(value[0].slot - q.requestedAt) * SLOT_MS;
    }
    await store.fulfilled(db, {
      request,
      requester: q.requester,
      demo: q.requester === demo.address,
      requestedSlot: Number(q.requestedAt),
      vrfSlot: q.vrfSlot,
      salt: hex(q.salt),
      root: hex(q.root),
      slotHash: hex(q.slotHash),
      proof: this.#proof(q),
      randomness: hex(q.randomness),
      signature,
      answerMs,
      now: this.#now(),
    });
  }

  /** Rows still marked pending that the scan did not return: settle them from their accounts. */
  async #reconcile(found: Found[]) {
    const { db, log } = this.#deps;
    const open = new Set<string>(found.map((p) => p.address));
    const stale = (await store.pendingRows(db, 200)).filter((r) => !open.has(r.request)).slice(0, 5);
    for (const row of stale) {
      try {
        const q = await this.#chainRequest(row.request);
        if (!q) {
          // Gone: a roll that never landed, or a request closed before it was recorded.
          if (this.#now() - row.created_ms >= NEVER_LANDED_MS) await store.drop(db, row.request);
        } else if (q.status === STATUS.fulfilled) await this.#recordFulfilled(row.request, null);
        else if (q.status === STATUS.cancelled) await store.cancelled(db, row.request);
      } catch (error) {
        log('reconcile_failed', { request: row.request, error: (error as Error).message });
      }
    }
  }

  /** Closes answered demo rolls so their rent returns to the demo wallet. */
  async closeDue() {
    const { rpc, db, demo, log } = this.#deps;
    for (const { request } of await store.closable(db, this.#now() - CLOSE_AFTER_MS, 3)) {
      try {
        const q = await this.#chainRequest(request);
        if (q?.status === STATUS.pending) continue;
        if (q && q.requester === demo.address) {
          await sendInstructions(rpc, demo, [closeIx({ requester: demo, request: request as Address })], { pollMs: this.#pollMs });
          log('closed', { request });
        }
        await store.closed(db, request);
      } catch (error) {
        log('close_failed', { request, error: (error as Error).message });
      }
    }
  }

  // ── API ───────────────────────────────────────────────────────────────

  async #caller(ip: string) {
    return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ip))));
  }

  async #demoBalance() {
    const now = this.#now();
    if (!this.#balance || now - this.#balance.at > 10_000) {
      const { value } = await this.#deps.rpc.getBalance(this.#deps.demo.address, { commitment: 'confirmed' }).send(timeout());
      this.#balance = { at: now, lamports: value };
    }
    return this.#balance.lamports;
  }

  async roll(ip: string): Promise<Reply> {
    const { rpc, db, demo, oracle, log } = this.#deps;
    const who = await this.#caller(ip);
    // Refuse before any RPC call, so a flood costs no credits.
    let seconds = this.#limits.wait('roll', who, ROLLS_PER_DAY);
    if (seconds) return tooMany(seconds);
    if ((await this.#demoBalance()) < MIN_DEMO_LAMPORTS) {
      return fail(503, 'demo_empty', 'Free rolls are paused: the demo wallet is low on devnet SOL.');
    }
    seconds = this.#limits.take('roll', who, ROLL_GAP_MS, ROLLS_PER_DAY);
    if (seconds) return tooMany(seconds);

    const seed = crypto.getRandomValues(new Uint8Array(32));
    const { request, instruction } = await prepareRequest(rpc, { requester: demo, oracle, seed });
    // The row goes in before the send: if the outcome is unknown, reconcile settles it from the chain.
    await store.seen(db, { request, requester: demo.address, demo: true, requestedSlot: null, vrfSlot: null, now: this.#now() });
    let signature: Signature;
    try {
      signature = await sendInstructions(rpc, demo, [instruction], { pollMs: this.#pollMs });
    } catch (error) {
      const code = programErrorCode(error);
      if (code !== undefined) await store.drop(db, request); // the program refused it, so it never landed
      log('roll_failed', { request, code, error: (error as Error).message });
      return fail(503, 'roll_failed', 'Devnet did not take the roll. Try again in a moment.');
    }
    this.#expect.set(request, this.#now() + EXPECT_MS);
    return { ...ok({ request, signature }), wake: true };
  }

  async poke(request: string, ip: string): Promise<Reply> {
    if (!isAddress(request)) return fail(400, 'bad_address', 'That is not a Solana address.');
    const row = await store.get(this.#deps.db, request);
    if (row && row.status !== 'pending') return ok({ request, status: row.status });
    const seconds = this.#limits.take('lookup', await this.#caller(ip), LOOKUP_GAP_MS, LOOKUPS_PER_DAY);
    if (seconds) return tooMany(seconds);
    const q = await this.#chainRequest(request);
    if (!q) return fail(404, 'unknown_request', UNKNOWN);
    const reply = ok({ request, status: STATUS_NAMES[q.status] });
    if (q.status !== STATUS.pending) return reply;
    this.#expect.set(request, this.#now() + EXPECT_MS);
    return { ...reply, wake: true };
  }

  async one(request: string, ip: string): Promise<Reply> {
    if (!isAddress(request)) return fail(400, 'bad_address', 'That is not a Solana address.');
    const row = await store.get(this.#deps.db, request);
    if (row) {
      return ok({
        ...view(row),
        oracle: this.#deps.oracle,
        salt: row.salt,
        root: row.root,
        slotHash: row.slot_hash,
        proof: row.proof,
      });
    }
    // Not seen by the node: one live read, rationed.
    const now = this.#now();
    if ((this.#unknown.get(request) ?? 0) > now) return fail(404, 'unknown_request', UNKNOWN);
    const seconds = this.#limits.take('lookup', await this.#caller(ip), LOOKUP_GAP_MS, LOOKUPS_PER_DAY);
    if (seconds) return tooMany(seconds);
    const q = await this.#chainRequest(request);
    if (!q) {
      if (this.#unknown.size > 1_000) this.#unknown.clear();
      this.#unknown.set(request, now + 5_000);
      return fail(404, 'unknown_request', UNKNOWN);
    }
    const done = q.status === STATUS.fulfilled;
    return ok({
      request,
      requester: q.requester,
      status: STATUS_NAMES[q.status],
      requestedSlot: Number(q.requestedAt),
      vrfSlot: q.vrfSlot,
      randomness: done ? hex(q.randomness) : null,
      fulfillSignature: null,
      answerMs: null,
      fulfilledAt: null,
      demo: q.requester === this.#deps.demo.address,
      oracle: q.oracle,
      salt: hex(q.salt),
      root: hex(q.root),
      slotHash: done ? hex(q.slotHash) : null,
      proof: this.#proof(q),
    });
  }

  async list(limit: number): Promise<Reply> {
    return ok((await store.list(this.#deps.db, limit)).map(view));
  }

  async stats(): Promise<Reply> {
    const now = this.#now();
    if (this.#stats && now - this.#stats.at < STATS_MS) return this.#stats.reply;
    let state = this.#state;
    // The node's own passes keep this fresh; a read here is only for a cold start or a stopped node.
    if (!state || now - state.at > 60_000) {
      state = await this.#readOracle().catch((error) => {
        if (!state) throw error;
        return state;
      });
    }
    const { account, lamports } = state;
    this.#rent ??= await this.#deps.rpc.getMinimumBalanceForRentExemption(BigInt(ORACLE_LEN)).send(timeout());
    const { answered24h, medianAnswerMs } = await store.summary(this.#deps.db, now - 86_400_000);
    const lastTickAt = this.lastTickAt;
    const reply = ok({
      cluster: 'devnet',
      programId: PROGRAM_ID,
      oracle: this.#deps.oracle,
      stakeLamports: Number(lamports - this.#rent),
      feeLamports: Number(account.fee),
      penaltyLamports: Number(account.penalty),
      timeoutSlots: Number(account.timeout),
      keyRoot: hex(account.root),
      slotsUsed: account.nextSlot,
      slotsTotal: SLOTS,
      answered: Number(account.totalFulfilled),
      answered24h,
      medianAnswerMs,
      nodeOnline: lastTickAt !== null && now - lastTickAt < ONLINE_MS,
      lastTickAt,
    });
    this.#stats = { at: now, reply };
    return reply;
  }
}

/** A history row as the API shows it. */
const view = (r: store.Row) => ({
  request: r.request,
  requester: r.requester,
  status: r.status,
  requestedSlot: r.requested_slot,
  vrfSlot: r.vrf_slot,
  randomness: r.randomness,
  fulfillSignature: r.fulfill_signature,
  answerMs: r.answer_ms,
  fulfilledAt: r.fulfilled_ms,
  demo: r.demo === 1,
});
