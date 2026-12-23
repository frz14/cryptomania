// Client for the Cryptomania program: PDAs, account decoders, instruction builders and RPC helpers.
// Layouts follow ../../INTERFACE.md. Browser-safe: no Node APIs.
import {
  AccountRole,
  SOLANA_ERROR__INSTRUCTION_ERROR__CUSTOM,
  address,
  appendTransactionMessageInstructions,
  createTransactionMessage,
  getAddressDecoder,
  getAddressEncoder,
  getBase58Decoder,
  getBase58Encoder,
  getBase64EncodedWireTransaction,
  getBase64Encoder,
  getProgramDerivedAddress,
  getSignatureFromTransaction,
  getSolanaErrorFromTransactionError,
  getU64Encoder,
  isSolanaError,
  pipe,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLifetimeUsingBlockhash,
  signTransactionMessageWithSigners,
  type Address,
  type Base58EncodedBytes,
  type Instruction,
  type Rpc,
  type Signature,
  type SolanaRpcApi,
  type TransactionSigner,
} from '@solana/kit';

import { PROOF_BYTES, PUBLIC_KEY_BYTES, verify } from './vrf.ts';

export const PROGRAM_ID = address('CMAJcfq5BG2175jLtnQ5uFgvGNw9g1ahGss2teqSfdtK');
export const SYSTEM_PROGRAM = address('11111111111111111111111111111111');
export const SLOT_HASHES_SYSVAR = address('SysvarS1otHashes111111111111111111111111111');
export const COMPUTE_BUDGET_PROGRAM = address('ComputeBudget111111111111111111111111111111');

export const ORACLE_LEN = 224;
export const REQUEST_LEN = 656;
export const KEY_DELAY_SLOTS = 150n;
export const STATUS = { pending: 0, fulfilled: 1, cancelled: 2 } as const;
export const CALLBACK = { none: 0, waiting: 1, done: 2 } as const;
const IX = { initOracle: 0, rotateKey: 1, setTerms: 2, withdraw: 3, request: 4, fulfill: 5, callback: 6, cancel: 7, close: 8 };
const RPC_TIMEOUT_MS = 15_000;

export const ERRORS: Record<number, [name: string, meaning: string]> = {
  6000: ['WrongAccount', 'an account does not belong to this request or oracle'],
  6001: ['NotAuthority', 'this keypair is not the oracle authority'],
  6002: ['BadTerms', 'the timeout must be 50 to 400 slots'],
  6003: ['KeyExhausted', 'the key has no slots left; rotate to a new key'],
  6004: ['InsufficientStake', 'the oracle stake cannot cover another penalty; fund the oracle or use another one'],
  6005: ['NotPending', 'the request is already fulfilled or cancelled'],
  6006: ['InvalidProof', 'the proof does not match the request key and slot'],
  6007: ['TooEarly', 'the deadline has not passed yet; try again later'],
  6008: ['StillPending', 'fulfil or cancel the request before closing it'],
  6009: ['NoCallback', 'no callback is waiting on this request'],
  6010: ['CallbackMismatch', 'the callback program or accounts differ from the request'],
  6011: ['BadCallback', 'the callback program, data or accounts are not allowed'],
  6012: ['NotRequester', 'only the requester can do this'],
  6013: ['BelowLocked', 'that would take the oracle below its rent plus locked penalties'],
  6014: ['WrongPda', 'an address is not the expected program address'],
  6015: ['TermsChanged', 'the oracle now asks for more than you accepted; read its terms and try again'],
  6016: ['SlotHashUnavailable', 'the request slot hash is not readable: too soon (try again) or over about 512 slots old (cancel)'],
  6017: ['KeyReused', 'that key is already the current or pending one; use a new seed'],
  6018: ['AccountInUse', 'the address already holds an account that cannot be taken over'],
};

/** The custom program error code inside a send or simulation failure, if there is one. */
export function programErrorCode(error: unknown): number | undefined {
  for (let e = error; e; e = (e as Error).cause) {
    if (isSolanaError(e, SOLANA_ERROR__INSTRUCTION_ERROR__CUSTOM)) return Number(e.context.code);
  }
  return undefined;
}

const utf8 = new TextEncoder();
const addressBytes = (a: Address) => getAddressEncoder().encode(a);
const u64 = (n: bigint) => getU64Encoder().encode(n);

function concat(...parts: ArrayLike<number>[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

// ── PDAs and the VRF message ────────────────────────────────────────────

async function pda(...seeds: Parameters<typeof getProgramDerivedAddress>[0]['seeds']): Promise<Address> {
  return (await getProgramDerivedAddress({ programAddress: PROGRAM_ID, seeds }))[0];
}

export const findOraclePda = (authority: Address) => pda('oracle', addressBytes(authority));
export const findRequestPda = (oracle: Address, requester: Address, seed: Uint8Array) =>
  pda('request', addressBytes(oracle), addressBytes(requester), seed);
/** The signer of a callback: one per requester, so a consumer program checks for its own. */
export const findIdentityPda = (requester: Address) => pda('identity', addressBytes(requester));

/** `slotHash` is the hash of the slot the request was made in, as stored in a fulfilled request. */
export function requestMessage(request: Address, slotHash: Uint8Array): Uint8Array {
  if (slotHash.length !== 32) throw new Error('a slot hash is 32 bytes');
  return concat(utf8.encode('cryptomania/v2/randomness'), addressBytes(PROGRAM_ID), addressBytes(request), slotHash);
}

// ── account decoders ────────────────────────────────────────────────────

function reader(data: Uint8Array, discriminator: string, length: number) {
  if (data.length !== length || new TextDecoder().decode(data.subarray(0, 8)) !== discriminator) {
    throw new Error(`not a ${discriminator} account`);
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  return {
    u8: (at: number) => data[at],
    u32: (at: number) => view.getUint32(at, true),
    u64: (at: number) => view.getBigUint64(at, true),
    bytes: (at: number, n: number) => data.slice(at, at + n),
    address: (at: number) => getAddressDecoder().decode(data.subarray(at, at + 32)),
  };
}

export function decodeOracle(data: Uint8Array) {
  const r = reader(data, 'CMORACLE', ORACLE_LEN);
  return {
    authority: r.address(8),
    salt: r.bytes(40, 16),
    root: r.bytes(56, 32),
    nextSlot: r.u32(88),
    keyCount: r.u32(92),
    pendingSalt: r.bytes(96, 16),
    pendingRoot: r.bytes(112, 32),
    pendingActivation: r.u64(144),
    fee: r.u64(152),
    penalty: r.u64(160),
    timeout: r.u64(168),
    locked: r.u64(176),
    pendingCount: r.u64(184),
    totalRequests: r.u64(192),
    totalFulfilled: r.u64(200),
    totalCancelled: r.u64(208),
    bump: r.u8(216),
  };
}

export function decodeRequest(data: Uint8Array) {
  const r = reader(data, 'CMREQST2', REQUEST_LEN);
  return {
    oracle: r.address(8),
    requester: r.address(40),
    seed: r.bytes(72, 32),
    salt: r.bytes(104, 16),
    root: r.bytes(120, 32),
    vrfSlot: r.u32(152),
    status: r.u8(156),
    callbackState: r.u8(157),
    requestedAt: r.u64(160),
    fee: r.u64(168),
    penalty: r.u64(176),
    deadline: r.u64(184),
    randomness: r.bytes(192, 32),
    callbackProgram: r.address(224),
    callbackData: r.bytes(256, r.u8(159)),
    callbackAccounts: Array.from({ length: r.u8(158) }, (_, i) => ({
      address: r.address(288 + 33 * i),
      writable: r.u8(288 + 33 * i + 32) === 1,
    })),
    bump: r.u8(618),
    /** Zero until fulfilment. */
    slotHash: r.bytes(624, 32),
  };
}

export type OracleAccount = ReturnType<typeof decodeOracle>;
export type RequestAccount = ReturnType<typeof decodeRequest>;

// ── instructions ────────────────────────────────────────────────────────

const writable = (a: Address) => ({ address: a, role: AccountRole.WRITABLE });
const readonly = (a: Address) => ({ address: a, role: AccountRole.READONLY });
const signer = (s: TransactionSigner, write: boolean) => ({
  address: s.address,
  role: write ? AccountRole.WRITABLE_SIGNER : AccountRole.READONLY_SIGNER,
  signer: s,
});
const ix = (accounts: Instruction['accounts'], ...data: ArrayLike<number>[]): Instruction => ({
  programAddress: PROGRAM_ID,
  accounts,
  data: concat(...data),
});

function key48(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== PUBLIC_KEY_BYTES) throw new Error('a public key is 48 bytes: salt then root');
  return publicKey;
}

type Terms = { fee: bigint; penalty: bigint; timeout: bigint };

export function initOracleIx(a: { authority: TransactionSigner; oracle: Address; publicKey: Uint8Array } & Terms) {
  return ix(
    [signer(a.authority, true), writable(a.oracle), readonly(SYSTEM_PROGRAM)],
    [IX.initOracle], key48(a.publicKey), u64(a.fee), u64(a.penalty), u64(a.timeout),
  );
}

export function rotateKeyIx(a: { authority: TransactionSigner; oracle: Address; publicKey: Uint8Array }) {
  return ix([signer(a.authority, false), writable(a.oracle)], [IX.rotateKey], key48(a.publicKey));
}

export function setTermsIx(a: { authority: TransactionSigner; oracle: Address } & Terms) {
  return ix([signer(a.authority, false), writable(a.oracle)], [IX.setTerms], u64(a.fee), u64(a.penalty), u64(a.timeout));
}

export function withdrawIx(a: { authority: TransactionSigner; oracle: Address; recipient: Address; amount: bigint }) {
  return ix(
    [signer(a.authority, false), writable(a.oracle), writable(a.recipient)],
    [IX.withdraw], u64(a.amount),
  );
}

export type Callback = {
  program: Address;
  /** Prefix of the callback's instruction data, at most 32 bytes. */
  data: Uint8Array;
  accounts: { address: Address; writable: boolean }[];
};

/** The most a requester will accept: the request fails if the oracle's terms moved past them. */
export type Limits = { maxFee: bigint; minPenalty: bigint; maxTimeout: bigint };

export function requestIx(
  a: { requester: TransactionSigner; oracle: Address; request: Address; seed: Uint8Array; callback?: Callback } & Limits,
) {
  if (a.seed.length !== 32) throw new Error('a request seed is 32 bytes');
  const cb = a.callback;
  if (cb && (cb.data.length > 32 || cb.accounts.length > 10)) {
    throw new Error('a callback takes at most 32 bytes of data and 10 accounts');
  }
  return ix(
    [signer(a.requester, true), writable(a.oracle), writable(a.request), readonly(SYSTEM_PROGRAM)],
    [IX.request], a.seed, u64(a.maxFee), u64(a.minPenalty), u64(a.maxTimeout),
    ...(cb
      ? [
          [1], addressBytes(cb.program), [cb.data.length], cb.data, [cb.accounts.length],
          ...cb.accounts.map((c) => concat(addressBytes(c.address), [c.writable ? 1 : 0])),
        ]
      : [[0]]),
  );
}

export function fulfillIx(a: { oracle: Address; request: Address; proof: Uint8Array }) {
  return ix([writable(a.oracle), writable(a.request), readonly(SLOT_HASHES_SYSVAR)], [IX.fulfill], a.proof);
}

/** Runs a fulfilled request's callback. `data` is the decoded request account. */
export async function callbackIx(request: Address, data: RequestAccount) {
  return ix(
    [
      writable(request),
      readonly(data.callbackProgram),
      readonly(await findIdentityPda(data.requester)),
      ...data.callbackAccounts.map((c) => (c.writable ? writable(c.address) : readonly(c.address))),
    ],
    [IX.callback],
  );
}

export function cancelIx(a: { requester: TransactionSigner; oracle: Address; request: Address }) {
  return ix([signer(a.requester, true), writable(a.oracle), writable(a.request)], [IX.cancel]);
}

export function closeIx(a: { requester: TransactionSigner; request: Address }) {
  return ix([signer(a.requester, true), writable(a.request)], [IX.close]);
}

/** A plain system transfer, which is how an oracle's stake is funded. */
export function transferIx(from: TransactionSigner, to: Address, lamports: bigint): Instruction {
  return {
    programAddress: SYSTEM_PROGRAM,
    accounts: [signer(from, true), writable(to)],
    data: concat([2, 0, 0, 0], u64(lamports)),
  };
}

export function computeUnitLimitIx(units: number): Instruction {
  const data = new Uint8Array(5);
  data[0] = 2;
  new DataView(data.buffer).setUint32(1, units, true);
  return { programAddress: COMPUTE_BUDGET_PROGRAM, accounts: [], data };
}

// ── RPC ─────────────────────────────────────────────────────────────────

export type CryptomaniaRpc = Rpc<SolanaRpcApi>;
const timeout = () => ({ abortSignal: AbortSignal.timeout(RPC_TIMEOUT_MS) });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Signs, sends and waits for `confirmed`, rebroadcasting the same signed transaction until it lands
 * or its blockhash expires.
 */
export async function sendInstructions(
  rpc: CryptomaniaRpc,
  payer: TransactionSigner,
  instructions: Instruction[],
  { pollMs = 400 } = {},
): Promise<Signature> {
  const { value: blockhash } = await rpc.getLatestBlockhash({ commitment: 'confirmed' }).send(timeout());
  const message = pipe(
    createTransactionMessage({ version: 0 }),
    (m) => setTransactionMessageFeePayerSigner(payer, m),
    (m) => setTransactionMessageLifetimeUsingBlockhash(blockhash, m),
    (m) => appendTransactionMessageInstructions(instructions, m),
  );
  const transaction = await signTransactionMessageWithSigners(message);
  const signature = getSignatureFromTransaction(transaction);
  const wire = getBase64EncodedWireTransaction(transaction);
  await rpc.sendTransaction(wire, { encoding: 'base64', preflightCommitment: 'confirmed' }).send(timeout());
  for (;;) {
    const { value: [status] } = await rpc.getSignatureStatuses([signature]).send(timeout());
    if (status?.err) throw getSolanaErrorFromTransactionError(status.err);
    if (status && status.confirmationStatus !== 'processed') return signature;
    const height = await rpc.getBlockHeight({ commitment: 'confirmed' }).send(timeout());
    if (height > blockhash.lastValidBlockHeight) {
      throw new Error(`transaction ${signature} expired before it was confirmed`);
    }
    await sleep(pollMs);
    await rpc.sendTransaction(wire, { encoding: 'base64', skipPreflight: true }).send(timeout()).catch(() => {});
  }
}

/** The data of a program-owned account, or null if it does not exist. */
export async function fetchProgramData(rpc: CryptomaniaRpc, account: Address): Promise<Uint8Array | null> {
  const { value } = await rpc
    .getAccountInfo(account, { encoding: 'base64', commitment: 'confirmed' })
    .send(timeout());
  if (!value) return null;
  // Anyone can create an account with these bytes under another program.
  if (value.owner !== PROGRAM_ID) throw new Error(`${account} is not owned by the Cryptomania program`);
  return new Uint8Array(getBase64Encoder().encode(value.data[0]));
}

export async function fetchOracle(rpc: CryptomaniaRpc, oracle: Address): Promise<OracleAccount | null> {
  const data = await fetchProgramData(rpc, oracle);
  return data && decodeOracle(data);
}

export async function fetchRequest(rpc: CryptomaniaRpc, request: Address): Promise<RequestAccount | null> {
  const data = await fetchProgramData(rpc, request);
  return data && decodeRequest(data);
}

async function findRequests(rpc: CryptomaniaRpc, oracle: Address, stateBytes: number[]) {
  const found = await rpc
    .getProgramAccounts(PROGRAM_ID, {
      // Never `processed`: fulfilling publishes the slot's secret, which must not happen for a
      // request that could still vanish and hand its slot to someone else.
      commitment: 'confirmed',
      encoding: 'base64',
      filters: [
        { dataSize: BigInt(REQUEST_LEN) },
        { memcmp: { offset: 8n, bytes: oracle as string as Base58EncodedBytes, encoding: 'base58' } },
        {
          memcmp: {
            offset: 156n,
            bytes: getBase58Decoder().decode(new Uint8Array(stateBytes)) as Base58EncodedBytes,
            encoding: 'base58',
          },
        },
      ],
    })
    .send(timeout());
  return found.map(({ pubkey, account }) => ({
    address: pubkey,
    request: decodeRequest(new Uint8Array(getBase64Encoder().encode(account.data[0]))),
  }));
}

export const findPendingRequests = (rpc: CryptomaniaRpc, oracle: Address) => findRequests(rpc, oracle, [STATUS.pending]);

export const findWaitingCallbacks = (rpc: CryptomaniaRpc, oracle: Address) =>
  findRequests(rpc, oracle, [STATUS.fulfilled, CALLBACK.waiting]);

/**
 * A request instruction and its address. Limits left out are the oracle's terms as they are now, so
 * a change of terms between this read and the send fails instead of costing more.
 */
export async function prepareRequest(
  rpc: CryptomaniaRpc,
  a: { requester: TransactionSigner; oracle: Address; seed: Uint8Array; callback?: Callback } & Partial<Limits>,
) {
  const terms = await fetchOracle(rpc, a.oracle);
  if (!terms) throw new Error(`no oracle at ${a.oracle}`);
  const limits: Limits = {
    maxFee: a.maxFee ?? terms.fee,
    minPenalty: a.minPenalty ?? terms.penalty,
    maxTimeout: a.maxTimeout ?? terms.timeout,
  };
  const request = await findRequestPda(a.oracle, a.requester.address, a.seed);
  return { request, limits, instruction: requestIx({ ...a, ...limits, request }) };
}

export async function waitForRandomness(
  rpc: CryptomaniaRpc,
  request: Address,
  { timeoutMs = 60_000, pollMs = 500 } = {},
): Promise<Uint8Array> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const account = await fetchRequest(rpc, request);
    if (account?.status === STATUS.fulfilled) return account.randomness;
    if (account?.status === STATUS.cancelled) throw new Error('the request was cancelled');
    if (Date.now() > end) throw new Error('no randomness yet; after the deadline the request can be cancelled');
    await sleep(pollMs);
  }
}

/**
 * Re-checks a fulfilled request without trusting the oracle or the program: takes the proof from the
 * Fulfill transaction in the request's history and verifies it here. The RPC is still trusted for
 * the account and the history, so use your own.
 */
export async function verifyRequest(
  rpc: CryptomaniaRpc,
  request: Address,
): Promise<{ account: RequestAccount; signature: Signature; proof: Uint8Array }> {
  const account = await fetchRequest(rpc, request);
  if (!account) throw new Error('no such request (it may have been closed)');
  if (account.status !== STATUS.fulfilled) throw new Error('the request is not fulfilled');
  // The program wrote the slot hash from the SlotHashes sysvar; an RPC has no call to re-check it.
  const message = requestMessage(request, account.slotHash);
  let before: Signature | undefined;
  for (;;) {
    const page = await rpc.getSignaturesForAddress(request, { commitment: 'confirmed', before }).send(timeout());
    for (const { signature } of page) {
      const tx = await rpc
        .getTransaction(signature, { commitment: 'confirmed', encoding: 'json', maxSupportedTransactionVersion: 1 })
        .send(timeout());
      if (!tx?.meta) continue;
      const loaded = 'loadedAddresses' in tx.meta ? tx.meta.loadedAddresses : undefined;
      const keys = [...tx.transaction.message.accountKeys, ...(loaded?.writable ?? []), ...(loaded?.readonly ?? [])];
      // A crank may call Fulfill from its own program, so inner instructions count too.
      const all = [
        ...tx.transaction.message.instructions,
        ...(tx.meta.innerInstructions ?? []).flatMap((i) => i.instructions),
      ];
      for (const i of all) {
        const { programIdIndex, accounts, data } = i as { programIdIndex: number; accounts: readonly number[]; data: string };
        if (keys[programIdIndex] !== PROGRAM_ID || keys[accounts[1]] !== request) continue;
        const bytes = new Uint8Array(getBase58Encoder().encode(data));
        if (bytes[0] !== IX.fulfill || bytes.length !== 1 + PROOF_BYTES) continue;
        const proof = bytes.slice(1);
        const output = verify(account.salt, account.root, account.vrfSlot, proof, message);
        if (output?.every((b, k) => b === account.randomness[k])) return { account, signature, proof };
      }
    }
    if (page.length === 0) throw new Error('no Fulfill transaction with a proof matching the stored randomness');
    before = page[page.length - 1].signature;
  }
}
