// End to end against the built program in LiteSVM, through the SDK.
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';

import { generateKeyPairSigner } from '@solana/kit';

import {
  CALLBACK,
  COMPUTE_BUDGET_PROGRAM,
  STATUS,
  callbackIx,
  cancelIx,
  closeIx,
  fetchRequest,
  findIdentityPda,
  findOraclePda,
  findPendingRequests,
  findRequestPda,
  findWaitingCallbacks,
  fulfillIx,
  initOracleIx,
  prepareRequest,
  requestIx,
  requestMessage,
  rotateKeyIx,
  setTermsIx,
  transferIx,
  verifyRequest,
  waitForRandomness,
  withdrawIx,
} from '../src/sdk.ts';
import type { MerkleTable } from '../src/vrf.ts';
import { SOL, TERMS, funded, newOracle, newRequest, newTable, rejects, send } from './helpers.ts';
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

async function fulfil(oracle: Awaited<ReturnType<typeof newOracle>>, request: Awaited<ReturnType<typeof newRequest>>, key = table) {
  const { vrfSlot } = await request.read();
  const cranker = await funded(svm);
  await send(svm, cranker, fulfillIx({ oracle: oracle.oracle, request: request.request, proof: key.prove(vrfSlot) }));
}

/** What the request's randomness must be: the table's output over the hash of the request's slot. */
async function expected(request: Awaited<ReturnType<typeof newRequest>>, key: MerkleTable, slot: number) {
  const { requestedAt, slotHash } = await request.read();
  assert.deepEqual(slotHash, svm.slotHash(requestedAt));
  return key.evaluate(slot, requestMessage(request.request, slotHash));
}

describe('request and fulfil', () => {
  test('init stores the key and terms, once', async () => {
    const o = await newOracle(svm, table, 0n);
    const account = await o.read();
    assert.equal(account.authority, o.authority.address);
    assert.deepEqual([...account.salt, ...account.root], [...table.publicKey()]);
    assert.deepEqual(
      [account.nextSlot, account.keyCount, account.fee, account.penalty, account.timeout],
      [0, 1, TERMS.fee, TERMS.penalty, TERMS.timeout],
    );
    await assert.rejects(fetchRequest(svm.rpc, o.authority.address), /not owned by the Cryptomania program/);
    await assert.rejects(
      send(svm, o.authority, initOracleIx({ authority: o.authority, oracle: o.oracle, publicKey: next.publicKey(), ...TERMS })),
    );
  });

  test('someone pre-funding the address cannot block an oracle or a request', async () => {
    const [authority, stranger] = [await funded(svm), await funded(svm)];
    const oracle = await findOraclePda(authority.address);
    await send(svm, stranger, transferIx(stranger, oracle, SOL));
    await send(svm, authority, initOracleIx({ authority, oracle, publicKey: table.publicKey(), ...TERMS }));
    const requester = await funded(svm);
    const seed = new Uint8Array(32);
    await send(svm, stranger, transferIx(stranger, await findRequestPda(oracle, requester.address, seed), SOL));
    const r = await newRequest(svm, oracle, { requester, seed });
    assert.equal((await r.read()).status, STATUS.pending);
  });

  test('a request is refused while the stake cannot cover the penalty, to the lamport', async () => {
    const o = await newOracle(svm, table, TERMS.penalty - 1n);
    await rejects(newRequest(svm, o.oracle), 6004);
    await send(svm, o.authority, transferIx(o.authority, o.oracle, 1n));
    await newRequest(svm, o.oracle);
    await rejects(newRequest(svm, o.oracle), 6004);
  });

  test('fulfilment writes MerkleTable.evaluate(slot, message) and pays the fee to the oracle', async () => {
    const o = await newOracle(svm, table);
    const first = await newRequest(svm, o.oracle);
    const second = await newRequest(svm, o.oracle);
    assert.deepEqual([(await first.read()).vrfSlot, (await second.read()).vrfSlot], [0, 1]);
    const [before, held] = [await svm.balance(o.oracle), await svm.balance(second.request)];
    await fulfil(o, second);
    const q = await second.read();
    assert.equal(q.status, STATUS.fulfilled);
    assert.deepEqual(q.randomness, await expected(second, table, 1));
    assert.deepEqual(await waitForRandomness(svm.rpc, second.request), q.randomness);
    assert.equal(await svm.balance(o.oracle), before + TERMS.fee);
    assert.equal(await svm.balance(second.request), held - TERMS.fee);
    const account = await o.read();
    assert.deepEqual([account.locked, account.pendingCount, account.totalFulfilled], [TERMS.penalty, 1n, 1n]);
    assert.deepEqual((await findPendingRequests(svm.rpc, o.oracle)).map((p) => p.address), [first.request]);
  });

  test('a wrong proof is refused and a second fulfil is refused', async () => {
    const o = await newOracle(svm, table);
    const r = await newRequest(svm, o.oracle);
    const cranker = await funded(svm);
    const good = table.prove(0);
    const bad = good.slice();
    bad[300] ^= 1;
    for (const proof of [bad, table.prove(1), next.prove(0)]) {
      await rejects(send(svm, cranker, fulfillIx({ oracle: o.oracle, request: r.request, proof })), 6006);
    }
    await send(svm, cranker, fulfillIx({ oracle: o.oracle, request: r.request, proof: good }));
    await rejects(send(svm, cranker, fulfillIx({ oracle: o.oracle, request: r.request, proof: good })), 6005);
    const other = await newOracle(svm, table);
    const pending = await newRequest(svm, o.oracle);
    await rejects(send(svm, cranker, fulfillIx({ oracle: other.oracle, request: pending.request, proof: table.prove(1) })), 6000);
  });

  test('verifyRequest finds the proof in the history and re-checks it', async () => {
    const o = await newOracle(svm, table);
    const r = await newRequest(svm, o.oracle);
    await assert.rejects(verifyRequest(svm.rpc, r.request), /not fulfilled/);
    await fulfil(o, r);
    const { account, proof, signature } = await verifyRequest(svm.rpc, r.request);
    assert.deepEqual(proof, table.prove(0));
    assert.deepEqual(account.randomness, await expected(r, table, 0));
    assert.equal(signature, svm.history.at(-1)!.signature);

    // A history that shows another proof does not pass.
    const sent = svm.history.at(-1)!.transaction as { message: { instructions: { data: string }[] } };
    const [fulfill] = sent.message.instructions;
    fulfill.data = fulfill.data.slice(0, -1) + (fulfill.data.endsWith('2') ? '3' : '2');
    await assert.rejects(verifyRequest(svm.rpc, r.request), /no Fulfill transaction/);
  });
});

describe('deadlines, stake and rent', () => {
  test('cancel waits for the deadline, then refunds the fee and pays the penalty', async () => {
    const o = await newOracle(svm, table);
    const r = await newRequest(svm, o.oracle);
    const cranker = await funded(svm);
    const stranger = await funded(svm);
    const cancel = (requester = r.requester) => send(svm, cranker, cancelIx({ requester, oracle: o.oracle, request: r.request }));
    await rejects(cancel(), 6007);
    const { deadline, requestedAt } = await r.read();
    assert.equal(deadline, requestedAt + TERMS.timeout);
    // The fake chain is at `deadline` when the transaction runs: still too early.
    await svm.warp(deadline);
    await rejects(cancel(), 6007);
    await svm.warp(deadline + 1n);
    await rejects(cancel(stranger), 6012);
    const [mine, theirs] = [await svm.balance(r.requester.address), await svm.balance(o.oracle)];
    await cancel();
    assert.equal(await svm.balance(r.requester.address), mine + TERMS.fee + TERMS.penalty);
    assert.equal(await svm.balance(o.oracle), theirs - TERMS.penalty);
    assert.equal((await r.read()).status, STATUS.cancelled);
    const account = await o.read();
    assert.deepEqual([account.locked, account.pendingCount, account.totalCancelled], [0n, 0n, 1n]);
    await rejects(cancel(), 6005);
    await rejects(fulfil(o, r), 6005);
    await assert.rejects(waitForRandomness(svm.rpc, r.request), /cancelled/);
  });

  test('withdraw keeps rent plus locked penalties, and only the authority may', async () => {
    const o = await newOracle(svm, table, SOL);
    await newRequest(svm, o.oracle);
    const free = SOL - TERMS.penalty;
    const recipient = (await generateKeyPairSigner()).address;
    const withdraw = (amount: bigint, authority = o.authority) =>
      send(svm, authority, withdrawIx({ authority, oracle: o.oracle, recipient, amount }));
    await rejects(withdraw(free + 1n), 6013);
    await rejects(withdraw(1n, await funded(svm)), 6001);
    await withdraw(free);
    assert.equal(await svm.balance(recipient), free);
    await rejects(withdraw(1n), 6013);
    await rejects(newRequest(svm, o.oracle), 6004);
  });

  test('close returns exactly the rent, only to the requester, and not while pending', async () => {
    const o = await newOracle(svm, table);
    const r = await newRequest(svm, o.oracle);
    const cranker = await funded(svm);
    const close = (requester = r.requester) => send(svm, cranker, closeIx({ requester, request: r.request }));
    await rejects(close(), 6008);
    await fulfil(o, r);
    await rejects(close(cranker), 6012);
    // After fulfilment the fee has left, so what remains is exactly the rent.
    const [before, rent] = [await svm.balance(r.requester.address), await svm.balance(r.request)];
    assert.ok(rent > 0n);
    await close();
    assert.equal(await svm.balance(r.requester.address), before + rent);
    assert.equal(await svm.balance(r.request), 0n);
    assert.equal(await fetchRequest(svm.rpc, r.request), null);
  });
});

describe('keys, terms and callbacks', () => {
  test('a rotated key takes over after 150 slots; older requests keep the old key', async () => {
    const o = await newOracle(svm, table);
    const old = await newRequest(svm, o.oracle);
    const rotate = (key: MerkleTable) =>
      send(svm, o.authority, rotateKeyIx({ authority: o.authority, oracle: o.oracle, publicKey: key.publicKey() }));
    await rejects(rotate(table), 6017);
    const at = svm.slot();
    await rotate(next);
    assert.equal((await o.read()).pendingActivation, at + 150n);
    await rejects(rotate(next), 6017);
    await svm.warp(at + 149n);
    const stillOld = await newRequest(svm, o.oracle);
    assert.deepEqual((await stillOld.read()).root, table.root);
    await svm.warp(at + 150n);
    const fresh = await newRequest(svm, o.oracle);
    const q = await fresh.read();
    assert.deepEqual([q.root, q.salt, q.vrfSlot], [next.root, next.salt, 0]);
    const account = await o.read();
    assert.deepEqual([account.keyCount, account.pendingActivation, account.nextSlot], [2, 0n, 1]);

    await rejects(fulfil(o, old, next), 6006);
    await fulfil(o, old, table);
    await fulfil(o, fresh, next);
    assert.deepEqual((await old.read()).randomness, await expected(old, table, 0));
    assert.deepEqual((await fresh.read()).randomness, await expected(fresh, next, 0));
  });

  test('new terms apply to new requests only, and the timeout is bounded', async () => {
    const o = await newOracle(svm, table);
    const old = await newRequest(svm, o.oracle);
    const set = (timeout: bigint) =>
      send(svm, o.authority, setTermsIx({ authority: o.authority, oracle: o.oracle, fee: 1n, penalty: 2n, timeout }));
    await rejects(set(49n), 6002);
    await rejects(set(401n), 6002);
    await set(400n);
    await set(50n);
    const fresh = await newRequest(svm, o.oracle);
    const [a, b] = [await old.read(), await fresh.read()];
    assert.deepEqual([a.fee, a.penalty, a.deadline - a.requestedAt], [TERMS.fee, TERMS.penalty, TERMS.timeout]);
    assert.deepEqual([b.fee, b.penalty, b.deadline - b.requestedAt], [1n, 2n, 50n]);
  });

  test('a request fails rather than accept terms worse than the requester named', async () => {
    const o = await newOracle(svm, table);
    await rejects(newRequest(svm, o.oracle, { maxFee: TERMS.fee - 1n }), 6015);
    await rejects(newRequest(svm, o.oracle, { minPenalty: TERMS.penalty + 1n }), 6015);
    await rejects(newRequest(svm, o.oracle, { maxTimeout: TERMS.timeout - 1n }), 6015);
    await newRequest(svm, o.oracle, { maxFee: TERMS.fee, minPenalty: TERMS.penalty, maxTimeout: TERMS.timeout });

    // The default limits are the terms read before sending: a change in between is caught.
    const requester = await funded(svm);
    const { instruction, limits } = await prepareRequest(svm.rpc, { requester, oracle: o.oracle, seed: new Uint8Array(32) });
    assert.deepEqual(limits, { maxFee: TERMS.fee, minPenalty: TERMS.penalty, maxTimeout: TERMS.timeout });
    await send(svm, o.authority, setTermsIx({ authority: o.authority, oracle: o.oracle, ...TERMS, fee: TERMS.fee + 1n }));
    await rejects(send(svm, requester, instruction), 6015);
  });

  test('fulfilment needs the request slot hash: not in the same slot, not after 512', async () => {
    const o = await newOracle(svm, table);
    svm.hold(true);
    const now = await newRequest(svm, o.oracle);
    await rejects(fulfil(o, now), 6016);
    svm.hold(false);
    await svm.warp(svm.slot() + 1n);
    await fulfil(o, now);

    const stale = await newRequest(svm, o.oracle);
    const { requestedAt } = await stale.read();
    await svm.warp(requestedAt + 513n);
    await rejects(fulfil(o, stale), 6016);
    await send(svm, await funded(svm), cancelIx({ requester: stale.requester, oracle: o.oracle, request: stale.request }));
    assert.equal((await stale.read()).status, STATUS.cancelled);
  });

  test('a callback waits for fulfilment, checks its accounts and runs once', async () => {
    const o = await newOracle(svm, table);
    const listed = (await generateKeyPairSigner()).address;
    // ComputeBudget does nothing when called, so it stands in for a consumer that succeeds.
    const callback = { program: COMPUTE_BUDGET_PROGRAM, data: new Uint8Array([7, 7]), accounts: [{ address: listed, writable: true }] };
    const r = await newRequest(svm, o.oracle, { callback });
    const q = await r.read();
    assert.deepEqual(
      [q.callbackState, q.callbackProgram, q.callbackData, q.callbackAccounts],
      [CALLBACK.waiting, callback.program, callback.data, callback.accounts],
    );
    const cranker = await funded(svm);
    await rejects(send(svm, cranker, await callbackIx(r.request, q)), 6009);
    await fulfil(o, r);
    assert.deepEqual((await findWaitingCallbacks(svm.rpc, o.oracle)).map((w) => w.address), [r.request]);
    await rejects(send(svm, cranker, await callbackIx(r.request, { ...q, callbackAccounts: [] })), 6010);
    // Each requester has its own identity signer; another one's is refused.
    assert.notEqual(await findIdentityPda(q.requester), await findIdentityPda(cranker.address));
    await rejects(send(svm, cranker, await callbackIx(r.request, { ...q, requester: cranker.address })), 6014);
    await rejects(
      send(svm, cranker, await callbackIx(r.request, { ...q, callbackAccounts: [{ address: cranker.address, writable: true }] })),
      6010,
    );
    await send(svm, cranker, await callbackIx(r.request, q));
    assert.equal((await r.read()).callbackState, CALLBACK.done);
    await rejects(send(svm, cranker, await callbackIx(r.request, q)), 6009);
    assert.deepEqual(await findWaitingCallbacks(svm.rpc, o.oracle), []);
  });

  test('a request with the most callback accounts and data fits in one transaction', async () => {
    const o = await newOracle(svm, table);
    const accounts = await Promise.all(
      Array.from({ length: 10 }, async () => ({ address: (await generateKeyPairSigner()).address, writable: true })),
    );
    const r = await newRequest(svm, o.oracle, {
      callback: { program: COMPUTE_BUDGET_PROGRAM, data: new Uint8Array(32), accounts },
    });
    await fulfil(o, r);
    await send(svm, await funded(svm), await callbackIx(r.request, await r.read()));
    const requester = await funded(svm);
    const request = await findRequestPda(o.oracle, requester.address, new Uint8Array(32));
    const bad = { program: COMPUTE_BUDGET_PROGRAM, data: new Uint8Array(33), accounts: [] };
    const limits = { maxFee: TERMS.fee, minPenalty: TERMS.penalty, maxTimeout: TERMS.timeout };
    assert.throws(
      () => requestIx({ requester, oracle: o.oracle, request, seed: new Uint8Array(32), callback: bad, ...limits }),
      /at most 32/,
    );
  });
});
