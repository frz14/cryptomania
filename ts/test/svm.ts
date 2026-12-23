// A local JSON-RPC server over LiteSVM (svm-bridge), so the SDK, the oracle node and the CLI run
// against a URL as they would on a cluster. It serves only the methods they call.
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

import {
  createSolanaRpc,
  getBase58Decoder,
  getBase58Encoder,
  getCompiledTransactionMessageDecoder,
  getSignatureFromTransaction,
  getTransactionDecoder,
  type Address,
} from '@solana/kit';

import { PROGRAM_ID } from '../src/sdk.ts';

export const PROGRAM_SO = fileURLToPath(
  new URL('../../programs/cryptomania/target/deploy/cryptomania.so', import.meta.url),
);

const b58 = (bytes: Uint8Array) => getBase58Decoder().decode(bytes);

function buildBridge(): string {
  const crate = fileURLToPath(new URL('./svm-bridge/', import.meta.url));
  const win = process.platform === 'win32';
  const local = join(homedir(), '.cargo', 'bin', win ? 'cargo.exe' : 'cargo');
  // The GNU toolchain on Windows lacks dlltool, so host builds use MSVC.
  const toolchain = win ? ['+stable-x86_64-pc-windows-msvc'] : [];
  execFileSync(existsSync(local) ? local : 'cargo', [...toolchain, 'build', '--quiet'], {
    cwd: crate,
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  return join(crate, 'target', 'debug', win ? 'svm-bridge.exe' : 'svm-bridge');
}

type Outcome = { err: any; logs: string[]; inner: { programIdIndex: number; accounts: number[]; data: string }[][] };
type Sent = { signature: string; slot: number; err: any; keys: string[]; transaction: object; meta: object };

export async function startSvm() {
  const child = spawn(buildBridge(), [], { stdio: ['pipe', 'pipe', 'inherit'] });
  const replies: ((line: string) => void)[] = [];
  createInterface({ input: child.stdout! }).on('line', (line) => replies.shift()!(line));
  const bridge = (...words: (string | number | bigint)[]): Promise<any> =>
    new Promise((resolve) => {
      replies.push((line) => resolve(JSON.parse(line)));
      child.stdin!.write(words.join(' ') + '\n');
    });

  let slot = 1;
  const history: Sent[] = [];
  const touched = new Set<string>();
  /** RPC methods that currently answer with an HTTP error, for outage tests. */
  const down = new Set<string>();
  /** While held, transactions do not move the chain on, so the next one runs in the same slot. */
  let held = false;
  /** While dropping, transactions are accepted and never land. */
  let dropping = false;

  await bridge('load', PROGRAM_ID, PROGRAM_SO);
  await bridge('warp', slot);

  async function account(address: string) {
    const a = await bridge('account', address);
    if (!a) return null;
    const data = Buffer.from(a.data, 'hex');
    return {
      data: [data.toString('base64'), 'base64'],
      executable: a.executable,
      lamports: a.lamports,
      owner: a.owner,
      rentEpoch: 0,
      space: data.length,
    };
  }

  async function sendTransaction(wire: string, config: { skipPreflight?: boolean } = {}) {
    const bytes = Buffer.from(wire, 'base64');
    const decoded = getTransactionDecoder().decode(bytes);
    const signature = getSignatureFromTransaction(decoded);
    // A rebroadcast of a landed transaction is accepted and not run again.
    if (history.some((t) => t.signature === signature)) return { result: signature };
    if (!config.skipPreflight) {
      const sim: Outcome = await bridge('send', bytes.toString('hex'), 'simulate');
      if (sim.err) {
        const data = { err: sim.err, logs: sim.logs, accounts: null, unitsConsumed: 0, returnData: null };
        return { error: { code: -32002, message: 'Transaction simulation failed', data } };
      }
    }
    if (dropping) return { result: signature };
    const done: Outcome = await bridge('send', bytes.toString('hex'), 'execute');
    // Only instruction errors land on a chain; anything else never gets into a block.
    if (done.err && !done.err.InstructionError) return { result: signature };
    const message = getCompiledTransactionMessageDecoder().decode(decoded.messageBytes);
    const keys = message.staticAccounts as readonly string[];
    for (const k of keys) touched.add(k);
    history.push({
      signature,
      slot,
      err: done.err,
      keys: [...keys],
      transaction: {
        signatures: [signature],
        message: {
          header: {
            numRequiredSignatures: message.header.numSignerAccounts,
            numReadonlySignedAccounts: message.header.numReadonlySignerAccounts,
            numReadonlyUnsignedAccounts: message.header.numReadonlyNonSignerAccounts,
          },
          accountKeys: keys,
          recentBlockhash: message.lifetimeToken,
          instructions: (message as any).instructions.map((i: any) => ({
            programIdIndex: i.programAddressIndex,
            accounts: i.accountIndices ?? [],
            data: b58(new Uint8Array(i.data ?? [])),
          })),
        },
      },
      meta: {
        err: done.err,
        fee: 5000,
        logMessages: done.logs,
        loadedAddresses: { writable: [], readonly: [] },
        innerInstructions: done.inner.map((list, index) => ({
          index,
          instructions: list.map((i) => ({ ...i, data: b58(Buffer.from(i.data, 'hex')) })),
        })),
      },
    });
    if (!held) await bridge('warp', ++slot);
    return { result: signature };
  }

  const methods: Record<string, (p: any[]) => Promise<any> | any> = {
    getSlot: () => slot,
    getBlockHeight: () => slot,
    getBalance: async ([address]) => ({ context: { slot }, value: (await account(address))?.lamports ?? 0 }),
    getLatestBlockhash: () => ({
      context: { slot },
      value: { blockhash: b58(randomBytes(32)), lastValidBlockHeight: slot + 150 },
    }),
    getAccountInfo: async ([address]) => ({ context: { slot }, value: await account(address) }),
    getSignatureStatuses: ([signatures]) => ({
      context: { slot },
      value: signatures.map((s: string) => {
        const t = history.find((h) => h.signature === s);
        return t ? { slot: t.slot, confirmations: null, err: t.err, confirmationStatus: 'confirmed' } : null;
      }),
    }),
    getProgramAccounts: async ([program, config]) => {
      const found = [];
      for (const pubkey of touched) {
        const a = await account(pubkey);
        if (!a || a.owner !== program) continue;
        const data = Buffer.from(a.data[0], 'base64');
        const matches = (config?.filters ?? []).every((f: any) => {
          if (f.dataSize !== undefined) return data.length === Number(f.dataSize);
          const { offset, bytes, encoding } = f.memcmp;
          const want = encoding === 'base64' ? Buffer.from(bytes, 'base64') : Buffer.from(getBase58Encoder().encode(bytes));
          return data.subarray(Number(offset), Number(offset) + want.length).equals(want);
        });
        if (matches) found.push({ pubkey, account: a });
      }
      return found;
    },
    getSignaturesForAddress: ([address, config]) => {
      let list = history.filter((t) => t.keys.includes(address)).reverse();
      if (config?.before) list = list.slice(list.findIndex((t) => t.signature === config.before) + 1);
      return list
        .slice(0, config?.limit ?? 1000)
        .map((t) => ({ signature: t.signature, slot: t.slot, err: t.err, memo: null, blockTime: null }));
    },
    getTransaction: ([signature]) => {
      const t = history.find((h) => h.signature === signature);
      return t ? { slot: t.slot, blockTime: null, version: 0, transaction: t.transaction, meta: t.meta } : null;
    },
  };

  // Requests are handled one at a time: the bridge and the slot counter are shared.
  let queue: Promise<unknown> = Promise.resolve();
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      queue = queue.then(async () => {
        const { id, method, params = [] } = JSON.parse(body);
        if (down.has(method)) return void res.writeHead(503).end('down');
        let reply: object;
        try {
          if (method === 'sendTransaction') reply = await sendTransaction(params[0], params[1]);
          else if (methods[method]) reply = { result: await methods[method](params) };
          else reply = { error: { code: -32601, message: `method not served by the test RPC: ${method}` } };
        } catch (e) {
          reply = { error: { code: -32603, message: String(e) } };
        }
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id, ...reply }));
      });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

  return {
    url,
    rpc: createSolanaRpc(url),
    history,
    down,
    slot: () => BigInt(slot),
    hold(on: boolean) {
      held = on;
    },
    drop(on: boolean) {
      dropping = on;
    },
    /** The made-up hash svm-bridge puts in SlotHashes for a slot. */
    slotHash(of: bigint) {
      const bytes = Buffer.alloc(32);
      for (let at = 0; at < 32; at += 8) bytes.writeBigUInt64LE(of, at);
      return new Uint8Array(bytes);
    },
    async warp(to: bigint) {
      slot = Number(to);
      await bridge('warp', slot);
    },
    async airdrop(address: Address, lamports: bigint) {
      await bridge('airdrop', address, lamports);
    },
    async balance(address: Address): Promise<bigint> {
      return BigInt((await bridge('account', address))?.lamports ?? 0);
    },
    /** Adds another program, for tests that need a consumer. */
    async load(address: Address, path: string) {
      await bridge('load', address, path);
    },
    async stop() {
      server.closeAllConnections();
      server.close();
      child.kill();
    },
  };
}

export type Svm = Awaited<ReturnType<typeof startSvm>>;
