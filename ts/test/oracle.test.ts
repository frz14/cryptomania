// The oracle node's loop, in process against LiteSVM.
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import { generateKeyPairSigner } from '@solana/kit';

import { MAX_CALLBACK_ATTEMPTS, OracleNode, keyWarnings, type OracleNodeDeps } from '../src/oracle.ts';
import {
  CALLBACK,
  COMPUTE_BUDGET_PROGRAM,
  STATUS,
  decodeOracle,
  fulfillIx,
  requestMessage,
  rotateKeyIx,
  waitForRandomness,
} from '../src/sdk.ts';
import { SLOTS, type MerkleTable } from '../src/vrf.ts';
import { MEMO_PROGRAM, funded, newOracle, newRequest, newTable, send } from './helpers.ts';
import { startSvm, type Svm } from './svm.ts';

let svm: Svm;
let table: MerkleTable;
let next: MerkleTable;
before(async () => {
  svm = await startSvm();
  table = newTable();
  next = newTable();
});
after(() => svm?.stop());

type Entry = { event: string; [k: string]: unknown };

async function setup(extra: Partial<OracleNodeDeps> = {}) {
  const o = await newOracle(svm, table);
  const entries: Entry[] = [];
  const deps: OracleNodeDeps = {
    rpc: svm.rpc,
    oracle: o.oracle,
    payer: await funded(svm),
    tables: [table],
    log: (event, fields) => entries.push({ event, ...fields }),
    ...extra,
  };
  const node = new OracleNode(deps);
  const pass = async (n = node) => {
    await n.tick();
    await n.settled();
  };
  const events = (name: string) => entries.filter((e) => e.event === name);
  return { ...o, deps, node, pass, entries, events };
}

const sentSince = (n: number) => svm.history.length - n;

describe('oracle node', () => {
  test('serves every pending request once', async () => {
    const s = await setup();
    const requests = [await newRequest(svm, s.oracle), await newRequest(svm, s.oracle), await newRequest(svm, s.oracle)];
    const mark = svm.history.length;
    await s.pass();
    assert.equal(sentSince(mark), 3);
    for (const [slot, r] of requests.entries()) {
      const q = await r.read();
      assert.equal(q.status, STATUS.fulfilled);
      assert.deepEqual(q.randomness, table.evaluate(slot, requestMessage(r.request, svm.slotHash(q.requestedAt))));
    }
    await s.pass();
    assert.equal(sentSince(mark), 3, 'a second pass must send nothing');
    assert.equal(s.events('fulfilled').length, 3);
  });

  test('runs a waiting callback right after fulfilling, in a second transaction', async () => {
    const s = await setup();
    const callback = { program: COMPUTE_BUDGET_PROGRAM, data: new Uint8Array([1]), accounts: [] };
    const r = await newRequest(svm, s.oracle, { callback });
    const mark = svm.history.length;
    await s.pass();
    assert.equal(sentSince(mark), 2);
    assert.equal((await r.read()).callbackState, CALLBACK.done);
    assert.equal(s.events('callback_done').length, 1);
  });

  test('a callback that always reverts cannot stop the fulfilment, and is given up on', async (t) => {
    const s = await setup();
    const memo = await svm.rpc.getAccountInfo(MEMO_PROGRAM, { encoding: 'base64' }).send();
    assert.equal(memo.value?.executable, true);
    // Memo rejects anything that is not UTF-8, so random callback data always makes it fail.
    const r = await newRequest(svm, s.oracle, { callback: { program: MEMO_PROGRAM, data: new Uint8Array([0xff]), accounts: [] } });
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const mark = svm.history.length;
    for (let i = 0; i < MAX_CALLBACK_ATTEMPTS + 3; i++) {
      await s.pass();
      t.mock.timers.tick(60_000);
    }
    const q = await r.read();
    assert.equal(q.status, STATUS.fulfilled);
    assert.equal(q.callbackState, CALLBACK.waiting);
    assert.equal(sentSince(mark), 1, 'only the Fulfill lands; failing callbacks are caught in preflight');
    assert.equal(s.events('callback_failed').length, MAX_CALLBACK_ATTEMPTS - 1);
    assert.equal(s.events('callback_gave_up').length, 1);
    assert.equal(s.events('callback_gave_up')[0].code, undefined, 'the failure is the consumer, not our program');
  });

  test('a restarted node finishes a callback that was left waiting', async () => {
    const s = await setup();
    const callback = { program: COMPUTE_BUDGET_PROGRAM, data: new Uint8Array(), accounts: [] };
    const r = await newRequest(svm, s.oracle, { callback });
    // What a node that died between its two transactions leaves behind.
    await send(svm, s.deps.payer, fulfillIx({ oracle: s.oracle, request: r.request, proof: table.prove(0) }));
    await s.pass(new OracleNode(s.deps));
    assert.equal((await r.read()).callbackState, CALLBACK.done);
  });

  test('two nodes on one oracle: one Fulfill lands, the other counts it as done', async () => {
    const s = await setup();
    await newRequest(svm, s.oracle);
    // A second payer: with the same one, both would sign the identical transaction.
    const other = new OracleNode({ ...s.deps, payer: await funded(svm) });
    const mark = svm.history.length;
    await Promise.all([s.node.tick(), other.tick()]);
    await Promise.all([s.node.settled(), other.settled()]);
    assert.equal(sentSince(mark), 1);
    assert.equal(s.events('fulfilled').length, 1);
    assert.equal(s.events('already_settled').length, 1);
    assert.equal(s.events('fulfill_failed').length, 0);
  });

  test('a request from the newest slot is retried once its slot hash exists', async (t) => {
    const s = await setup();
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    svm.hold(true);
    const r = await newRequest(svm, s.oracle);
    const mark = svm.history.length;
    await s.pass();
    assert.equal(sentSince(mark), 0, 'caught in preflight, so it costs no fee');
    assert.equal(s.events('slot_hash_unavailable').length, 1);
    assert.equal(s.events('fulfill_failed').length, 0);
    svm.hold(false);
    await svm.warp(svm.slot() + 1n);
    t.mock.timers.tick(500);
    await s.pass();
    assert.equal((await r.read()).status, STATUS.fulfilled);
  });

  test('a failed send is retried after a pause, not at once', async (t) => {
    const s = await setup();
    const r = await newRequest(svm, s.oracle);
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    svm.down.add('sendTransaction');
    await s.pass();
    svm.down.delete('sendTransaction');
    assert.equal(s.events('fulfill_failed').length, 1);
    await s.pass();
    assert.equal((await r.read()).status, STATUS.pending, 'still backing off');
    t.mock.timers.tick(2_000);
    await s.pass();
    assert.equal((await r.read()).status, STATUS.fulfilled);
  });

  test('a Fulfill that never lands is given up when its blockhash expires, then sent again', async (t) => {
    const s = await setup();
    const r = await newRequest(svm, s.oracle);
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    svm.drop(true);
    await s.node.tick();
    await sleep(100);
    assert.equal(s.events('fulfill_failed').length, 0, 'still waiting on the blockhash');
    await svm.warp(svm.slot() + 200n);
    await s.node.settled();
    svm.drop(false);
    assert.match(String(s.events('fulfill_failed')[0].error), /expired/);
    t.mock.timers.tick(2_000);
    await s.pass();
    assert.equal((await r.read()).status, STATUS.fulfilled);
  });

  test('serves old and new keys through a rotation, and says when a key is missing', async () => {
    const s = await setup();
    const old = await newRequest(svm, s.oracle);
    const at = svm.slot();
    await send(svm, s.authority, rotateKeyIx({ authority: s.authority, oracle: s.oracle, publicKey: next.publicKey() }));
    await svm.warp(at + 150n);
    const fresh = await newRequest(svm, s.oracle);
    await s.pass();
    assert.equal((await old.read()).status, STATUS.fulfilled);
    assert.equal((await fresh.read()).status, STATUS.pending);
    await s.pass();
    assert.equal(s.events('current_key_not_loaded').length, 1, 'warned once');
    assert.equal(s.events('no_key_for_request').length, 1);

    await s.pass(new OracleNode({ ...s.deps, tables: [table, next] }));
    assert.equal((await fresh.read()).status, STATUS.fulfilled);
  });

  test('warns before the key runs out of slots and about a pending key it does not hold', async () => {
    const s = await setup();
    const account = await s.read();
    const names = (o: ReturnType<typeof decodeOracle>, tables: MerkleTable[]) => keyWarnings(o, tables).map((w) => w.event);
    assert.deepEqual(names(account, [table]), []);
    const edge = Math.ceil(SLOTS * 0.9);
    assert.deepEqual(names({ ...account, nextSlot: edge - 1 }, [table]), []);
    assert.deepEqual(names({ ...account, nextSlot: edge }, [table]), ['rotate_key_soon']);
    const rotating = { ...account, nextSlot: edge, pendingSalt: next.salt.slice(), pendingRoot: next.root.slice(), pendingActivation: 9n };
    assert.deepEqual(names(rotating, [table, next]), []);
    assert.deepEqual(names(rotating, [table]), ['pending_key_not_loaded']);
  });

  test('the loop survives an RPC outage', async () => {
    const s = await setup();
    const stop = new AbortController();
    svm.down.add('getProgramAccounts');
    const running = s.node.run({ pollMs: 100, signal: stop.signal });
    while (s.events('rpc_error').length < 2) await sleep(50);
    svm.down.delete('getProgramAccounts');
    const r = await newRequest(svm, s.oracle);
    await waitForRandomness(svm.rpc, r.request, { timeoutMs: 15_000, pollMs: 50 });
    stop.abort();
    await running;
  });

  test('an account notification wakes the loop before the next poll', async () => {
    let notify = () => {};
    const rpcSubscriptions = {
      programNotifications: () => ({
        subscribe: async ({ abortSignal }: { abortSignal: AbortSignal }) =>
          (async function* () {
            abortSignal.addEventListener('abort', () => notify(), { once: true });
            while (!abortSignal.aborted) {
              await new Promise<void>((resolve) => (notify = resolve));
              if (!abortSignal.aborted) yield {};
            }
          })(),
      }),
    } as unknown as NonNullable<OracleNodeDeps['rpcSubscriptions']>;
    const s = await setup({ rpcSubscriptions });
    const stop = new AbortController();
    const running = s.node.run({ pollMs: 600_000, signal: stop.signal });
    await sleep(300); // let the first pass finish and the loop go to sleep
    const r = await newRequest(svm, s.oracle);
    notify();
    await waitForRandomness(svm.rpc, r.request, { timeoutMs: 10_000, pollMs: 50 });
    stop.abort();
    await running;
  });
});
