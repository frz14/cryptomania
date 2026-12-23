// The hosted node against the real program: ts/test's LiteSVM bridge as the cluster, node:sqlite as
// D1 and the Durable Object's storage. Needs cargo, like the ts tests.
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';

import {
  CALLBACK,
  COMPUTE_BUDGET_PROGRAM,
  STATUS,
  decodeOracle,
  requestMessage,
} from '../../ts/src/sdk.ts';
import { verify, type MerkleTable } from '../../ts/src/vrf.ts';
import { MEMO_PROGRAM, SOL, funded, newOracle, newRequest, newTable } from '../../ts/test/helpers.ts';
import { startSvm, type Svm } from '../../ts/test/svm.ts';
import { generateKeyPairSigner, type Address } from '../../ts/src/kit.ts';
import { CLOSE_AFTER_MS, OracleHost, SLOT_MS, type HostDeps } from '../src/host.ts';
import type { Reply } from '../src/api.ts';
import { fakeD1, fakeSql } from './api-fakes.ts';

let svm: Svm;
let table: MerkleTable;
before(async () => {
  svm = await startSvm();
  table = newTable();
});
after(() => svm?.stop());

type Body = Record<string, any>;
const body = (reply: Reply) => reply.body as Body;

async function setup({ stake = SOL, demoLamports }: { stake?: bigint; demoLamports?: bigint } = {}) {
  const o = await newOracle(svm, table, stake);
  const payer = await funded(svm);
  let demo = await funded(svm);
  if (demoLamports !== undefined) {
    demo = await generateKeyPairSigner();
    await svm.airdrop(demo.address, demoLamports);
  }
  const d1 = fakeD1();
  const calls: string[] = [];
  // The test RPC has no rent method; an oracle with no stake holds exactly the rent.
  const rent = await svm.balance((await newOracle(svm, table, 0n)).oracle);
  const rpc = new Proxy(svm.rpc, {
    get: (target, method: string) => (...args: unknown[]) => {
      calls.push(method);
      if (method === 'getMinimumBalanceForRentExemption') return { send: async () => rent };
      return (target as any)[method](...args);
    },
  });
  const events: string[] = [];
  let now = Date.now();
  const deps: HostDeps = {
    rpc,
    oracle: o.oracle,
    payer,
    demo,
    table: () => table,
    db: d1.db,
    sql: fakeSql(),
    log: (event) => events.push(event),
    now: () => now,
    sleep: async () => {},
    confirmPollMs: 5,
  };
  const host = new OracleHost(deps);
  return {
    ...o,
    deps,
    d1,
    demo,
    host,
    calls,
    events,
    advance: (ms: number) => (now += ms),
    get: async (request: string, ip = 'viewer') => body(await host.one(request, ip)),
    /** The RPC calls one more pass makes. */
    async quiet(h = host) {
      calls.length = 0;
      await h.tick();
      return calls;
    },
  };
}

/** What a browser would do with a row: run the opening against the root it names. */
function checks(row: Body) {
  const unhex = (s: string) => new Uint8Array(Buffer.from(s, 'hex'));
  const message = requestMessage(row.request as Address, unhex(row.slotHash));
  const output = verify(unhex(row.salt), unhex(row.root), row.vrfSlot, unhex(row.proof), message);
  return output !== null && Buffer.from(output).toString('hex') === row.randomness;
}

describe('hosted node: demo roll', () => {
  test('a roll is recorded before it is answered, then answered with a checkable proof', async () => {
    const s = await setup();
    const reply = await s.host.roll('203.0.113.1');
    assert.equal(reply.status, 200);
    assert.equal(reply.wake, true);
    const { request, signature } = body(reply);
    assert.ok(signature);
    const waiting = await s.get(request);
    assert.deepEqual([waiting.status, waiting.demo, waiting.proof, waiting.randomness], ['pending', true, null, null]);

    await s.host.tick();
    const row = await s.get(request);
    assert.equal(row.status, 'fulfilled');
    assert.equal(row.requester, s.demo.address);
    assert.equal(row.demo, true);
    assert.equal(row.answerMs, SLOT_MS, 'landed one slot after the request');
    assert.ok(row.fulfillSignature);
    assert.ok(row.fulfilledAt);
    assert.ok(checks(row));
    assert.deepEqual(await s.quiet(), ['getAccountInfo'], 'nothing new: an idle pass is one read');
  });

  test('a roll, its answer, its record and its close stay under 60 RPC credits', async (t) => {
    const s = await setup();
    s.calls.length = 0;
    await s.host.roll('a');
    await s.host.tick();
    s.advance(CLOSE_AFTER_MS + 1);
    await s.host.closeDue();
    const credits = s.calls.reduce((n, method) => n + (method === 'getProgramAccounts' ? 10 : 1), 0);
    t.diagnostic(`${credits} credits`);
    assert.ok(credits < 60, `${credits} credits`);
  });

  test('closes an answered roll after a while and can still prove it', async () => {
    const s = await setup();
    const { request } = body(await s.host.roll('203.0.113.1'));
    await s.host.tick();
    await s.host.closeDue();
    assert.ok((await svm.balance(request)) > 0n, 'kept open for /verify at first');
    s.advance(CLOSE_AFTER_MS + 1);
    const before = await svm.balance(s.demo.address);
    const rent = await svm.balance(request);
    await s.host.closeDue();
    assert.equal(await svm.balance(request), 0n);
    assert.equal(await svm.balance(s.demo.address), before + rent - 5_000n);
    const mark = svm.history.length;
    await s.host.closeDue();
    assert.equal(svm.history.length, mark, 'closed once');
    assert.ok(checks(await s.get(request)));
  });

  test('one roll per caller per 15 s and 300 a day', async () => {
    const s = await setup();
    assert.equal((await s.host.roll('a')).status, 200);
    const mark = svm.history.length;
    s.calls.length = 0;
    const again = await s.host.roll('a');
    assert.equal(again.status, 429);
    assert.ok(again.retryAfter! <= 15);
    assert.deepEqual(s.calls, [], 'refused without an RPC call');
    assert.equal(svm.history.length, mark);
    assert.equal((await s.host.roll('b')).status, 200);
    s.advance(15_000);
    assert.equal((await s.host.roll('a')).status, 200);

    s.deps.sql.exec('UPDATE budget SET n = 300');
    s.advance(15_000);
    const full = await s.host.roll('c');
    assert.equal(full.status, 429);
    assert.match(body(full).message, /Today/);
  });

  test('pauses rolls when the demo wallet is low', async () => {
    const s = await setup({ demoLamports: 49_000_000n });
    const mark = svm.history.length;
    const reply = await s.host.roll('a');
    assert.equal(reply.status, 503);
    assert.equal(body(reply).error, 'demo_empty');
    assert.equal(svm.history.length, mark);
    assert.equal(s.d1.rows().length, 0);
  });

  test('a roll the program refuses leaves no row', async () => {
    const s = await setup({ stake: 0n });
    const reply = await s.host.roll('a');
    assert.equal(reply.status, 503);
    assert.equal(body(reply).error, 'roll_failed');
    assert.equal(s.d1.rows().length, 0);
  });

  test('a roll with an unknown outcome is kept, then dropped once it cannot have landed', async () => {
    const s = await setup();
    svm.down.add('sendTransaction');
    const reply = await s.host.roll('a');
    svm.down.delete('sendTransaction');
    assert.equal(reply.status, 503);
    assert.equal(s.d1.rows().length, 1);
    await s.host.tick();
    assert.equal(s.d1.rows().length, 1, 'still within a blockhash life');
    s.advance(11 * 60_000);
    await s.host.tick();
    assert.equal(s.d1.rows().length, 0);
  });
});

describe('hosted node: other requesters', () => {
  test('answers a request and runs its callback, recording it in between', async () => {
    const s = await setup();
    const callback = { program: COMPUTE_BUDGET_PROGRAM, data: new Uint8Array([1]), accounts: [] };
    const r = await newRequest(svm, s.oracle, { callback });
    const mark = svm.history.length;
    await s.host.tick();
    assert.equal(svm.history.length - mark, 2);
    assert.equal((await r.read()).callbackState, CALLBACK.done);
    const row = await s.get(r.request);
    assert.deepEqual([row.status, row.demo, row.requester], ['fulfilled', false, r.requester.address]);
    assert.ok(checks(row));
    assert.deepEqual(await s.quiet(), ['getAccountInfo']);
  });

  test('a D1 outage never holds back the answer, and the history catches up', async () => {
    const s = await setup();
    const callback = { program: COMPUTE_BUDGET_PROGRAM, data: new Uint8Array([1]), accounts: [] };
    const r = await newRequest(svm, s.oracle, { callback });
    s.d1.broken.match = "'fulfilled'";
    await s.host.tick();
    assert.equal((await r.read()).callbackState, CALLBACK.done);
    assert.ok(s.events.includes('record_failed'));
    assert.equal((await s.get(r.request)).status, 'pending');

    // The same as dying right after the Fulfill: a new instance reads the answer from the chain.
    s.d1.broken.match = '';
    await new OracleHost(s.deps).tick();
    const row = await s.get(r.request);
    assert.equal(row.status, 'fulfilled');
    assert.equal(row.fulfillSignature, null);
    assert.ok(checks(row));
  });

  test('never publishes an opening for a request that is not answered', async () => {
    const s = await setup();
    const r = await newRequest(svm, s.oracle);
    const row = await s.get(r.request);
    assert.deepEqual([row.status, row.proof, row.randomness, row.slotHash], ['pending', null, null, null]);
    assert.equal(s.d1.rows().length, 0, 'a lookup writes nothing');
  });

  test('poke wakes the node for a pending request, and is cheap to repeat', async () => {
    const s = await setup();
    await s.host.tick();
    const r = await newRequest(svm, s.oracle);
    const first = await s.host.poke(r.request, 'a');
    assert.deepEqual([first.status, first.wake, body(first).status], [200, true, 'pending']);
    assert.equal((await s.host.poke(r.request, 'a')).status, 429);
    await s.host.tick();
    assert.equal((await r.read()).status, STATUS.fulfilled);
    s.calls.length = 0;
    const after = await s.host.poke(r.request, 'a');
    assert.deepEqual([after.status, after.wake, body(after).status], [200, undefined, 'fulfilled']);
    assert.deepEqual(s.calls, []);
  });

  test('unknown, foreign and malformed addresses are refused, and lookups are rationed', async () => {
    const s = await setup();
    const other = await setup();
    const foreign = await newRequest(svm, other.oracle);
    const nothing = (await generateKeyPairSigner()).address;
    assert.equal((await s.host.one('abc', 'a')).status, 400);
    assert.equal((await s.host.poke('abc', 'a')).status, 400);
    assert.equal((await s.host.one(nothing, 'a')).status, 404);
    s.calls.length = 0;
    assert.equal((await s.host.one(nothing, 'b')).status, 404);
    assert.deepEqual(s.calls, [], 'the miss is remembered');
    assert.equal((await s.host.one(s.oracle, 'b')).status, 404, 'a program account that is not a request');
    assert.equal((await s.host.one(foreign.request, 'c')).status, 404, "another oracle's request");
    assert.equal((await s.host.poke(foreign.request, 'd')).status, 404);
    assert.equal((await s.host.one(foreign.request + '1', 'c')).status, 400);
    assert.equal((await s.host.one(s.authority.address, 'c')).status, 429);
  });

  test('shows a request answered before it started keeping history', async () => {
    const s = await setup();
    const r = await newRequest(svm, s.oracle);
    await s.host.tick();
    const fresh = new OracleHost({ ...s.deps, db: fakeD1().db, sql: fakeSql() });
    const row = body(await fresh.one(r.request, 'a'));
    assert.equal(row.status, 'fulfilled');
    assert.ok(checks(row));
  });

  test('a request too old to answer is left alone and does not block a new one', async () => {
    const s = await setup();
    const old = await newRequest(svm, s.oracle);
    await svm.warp(svm.slot() + 600n);
    const mark = svm.history.length;
    await s.host.tick();
    assert.equal(svm.history.length, mark);
    assert.equal(s.events.includes('slot_hash_unavailable'), false);
    assert.equal((await s.get(old.request)).status, 'pending');
    assert.deepEqual(await s.quiet(), ['getAccountInfo']);
    const fresh = await newRequest(svm, s.oracle);
    await s.host.tick();
    assert.equal((await fresh.read()).status, STATUS.fulfilled);
  });

  test('a request from the newest slot is answered in the same pass', async () => {
    const s = await setup();
    const host = new OracleHost({ ...s.deps, sleep: undefined });
    svm.hold(true);
    const r = await newRequest(svm, s.oracle);
    setTimeout(async () => {
      svm.hold(false);
      await svm.warp(svm.slot() + 1n);
    }, 100);
    await host.tick();
    assert.ok(s.events.includes('slot_hash_unavailable'));
    assert.equal((await r.read()).status, STATUS.fulfilled);
  });

  test('a callback that keeps failing stops costing scans', async () => {
    const s = await setup();
    const r = await newRequest(svm, s.oracle, { callback: { program: MEMO_PROGRAM, data: new Uint8Array([0xff]), accounts: [] } });
    await s.host.tick();
    assert.equal((await r.read()).status, STATUS.fulfilled);
    await s.host.tick();
    assert.deepEqual(await s.quiet(), ['getAccountInfo'], 'given a rest after six scans');
    s.advance(5 * 60_000);
    assert.ok((await s.quiet()).includes('getProgramAccounts'), 'tried again later');
  });
});

describe('hosted node: stats and history', () => {
  test('reports the oracle, the last day and the heartbeat', async () => {
    const s = await setup();
    const cold = body(await s.host.stats());
    assert.deepEqual([cold.nodeOnline, cold.lastTickAt, cold.answered, cold.medianAnswerMs], [false, null, 0, null]);
    const first = body(await s.host.roll('a')).request;
    await s.host.tick();
    s.advance(20_000);
    const second = body(await s.host.roll('a')).request;
    await s.host.tick();
    s.advance(20_000);
    await s.host.tick();

    const stats = body(await s.host.stats());
    assert.equal(stats.cluster, 'devnet');
    assert.equal(stats.oracle, s.oracle);
    assert.equal(stats.answered, 2);
    assert.equal(stats.answered24h, 2);
    assert.equal(stats.medianAnswerMs, SLOT_MS);
    assert.equal(stats.nodeOnline, true);
    assert.equal(stats.slotsUsed, 2);
    assert.equal(stats.slotsTotal, 2 ** 20);
    assert.equal(stats.keyRoot, Buffer.from(table.root).toString('hex'));
    const chain = decodeOracle(Buffer.from((await svm.rpc.getAccountInfo(s.oracle, { encoding: 'base64' }).send()).value!.data[0], 'base64'));
    assert.equal(stats.feeLamports, Number(chain.fee));
    assert.equal(stats.stakeLamports, Number(SOL + 2n * chain.fee));
    s.advance(4 * 60_000);
    assert.equal(body(await s.host.stats()).nodeOnline, false);

    const list = (await s.host.list(50)).body as Body[];
    assert.deepEqual(list.map((r) => r.request), [second, first]);
    assert.equal(list[0].status, 'fulfilled');
    assert.equal('proof' in list[0], false);
    assert.equal(((await s.host.list(1)).body as Body[]).length, 1);
  });

  test('a push about the oracle wakes the node only when there is something new', async () => {
    const s = await setup();
    const push = async () => {
      const { value } = await svm.rpc.getAccountInfo(s.oracle, { encoding: 'base64' }).send();
      return JSON.stringify({ method: 'accountNotification', params: { result: { value: { owner: value!.owner, data: value!.data } } } });
    };
    await s.host.tick();
    assert.equal(s.host.noticed(await push()), false);
    await newRequest(svm, s.oracle);
    assert.equal(s.host.noticed(await push()), true);
    await s.host.tick();
    assert.equal(s.host.noticed(await push()), false);
    for (const junk of ['', 'x', '{}', '{"result":1}', '{"params":{"result":{"value":{"owner":"x"}}}}']) {
      assert.equal(s.host.noticed(junk), false);
    }
    assert.equal(JSON.parse(s.host.subscription()).params[0], s.oracle);
  });
});
