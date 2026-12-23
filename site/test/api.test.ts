// The HTTP layer, the limits, secret redaction and the 429 retry, with fakes only.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { fail, handleApi, ok, redact, type Backend } from '../src/api.ts';
import { createRpc } from '../src/host.ts';
import { createLimits } from '../src/limits.ts';
import * as store from '../src/store.ts';
import { fakeD1, fakeSql } from './api-fakes.ts';

const ADDRESS = '4k55E8P1c2UfEjJLLwoUWKzHXAvjMnLhaUhcchhg714e';

function setup(overrides: Partial<Backend> = {}) {
  const calls: unknown[][] = [];
  const record = (name: string) => async (...args: unknown[]) => (calls.push([name, ...args]), ok({ name }));
  const backend: Backend = {
    stats: record('stats'),
    list: record('list'),
    one: record('one'),
    roll: record('roll'),
    poke: record('poke'),
    ...overrides,
  };
  const logged: unknown[] = [];
  const call = async (path: string, init?: RequestInit) => {
    const res = await handleApi(new Request(`https://x.test${path}`, init), backend, (e, f) => logged.push([e, f]));
    return { res, body: res.status === 204 ? null : await res.json() };
  };
  return { call, calls, logged };
}

const post = (body?: string, ip = '203.0.113.9'): RequestInit => ({ method: 'POST', body, headers: { 'cf-connecting-ip': ip } });

describe('api', () => {
  test('GET is open to other sites and says how long it may be cached', async () => {
    const s = setup();
    const { res, body } = await s.call('/api/stats');
    assert.equal(res.status, 200);
    assert.deepEqual(body, { name: 'stats' });
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.equal(res.headers.get('cache-control'), 'public, max-age=10');
    const preflight = await s.call('/api/stats', { method: 'OPTIONS' });
    assert.equal(preflight.res.status, 204);
    assert.equal(preflight.res.headers.get('access-control-allow-methods'), 'GET');
  });

  test('POST routes are not offered to other sites', async () => {
    const s = setup();
    const { res } = await s.call('/api/roll', post());
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('access-control-allow-origin'), null);
    assert.deepEqual(s.calls, [['roll', '203.0.113.9']]);
  });

  test('wrong methods, unknown paths and bad input are refused before the node', async () => {
    const s = setup();
    const status = async (path: string, init?: RequestInit) => (await s.call(path, init)).res.status;
    assert.equal(await status('/api/roll'), 405);
    assert.equal(await status('/api/poke'), 405);
    assert.equal(await status('/api/stats', post()), 405);
    assert.equal(await status('/api/requests', post()), 405);
    assert.equal(await status(`/api/request/${ADDRESS}`, post()), 405);
    assert.equal(await status('/api/nope'), 404);
    assert.equal(await status('/api/request/not-an-address'), 400);
    assert.equal(await status(`/api/request/${ADDRESS}/x`), 400);
    for (const limit of ['0', '-1', 'x', '1e3', '99999']) assert.equal(await status(`/api/requests?limit=${limit}`), 400, limit);
    for (const body of ['', 'nope', '{}', 'null', '{"request":5}', '{"request":"../x"}', `{"request":"${'a'.repeat(300)}"}`]) {
      assert.equal(await status('/api/poke', post(body)), 400, body);
    }
    assert.deepEqual(s.calls, []);
  });

  test('passes on the address, the caller and a capped limit', async () => {
    const s = setup();
    await s.call(`/api/request/${ADDRESS}`, { headers: { 'cf-connecting-ip': '198.51.100.1' } });
    await s.call('/api/requests?limit=5000');
    await s.call('/api/requests');
    await s.call('/api/poke', post(JSON.stringify({ request: ADDRESS })));
    assert.deepEqual(s.calls, [['one', ADDRESS, '198.51.100.1'], ['list', 100], ['list', 50], ['poke', ADDRESS, '203.0.113.9']]);
  });

  test('a refusal keeps its status, retry-after and is never cached', async () => {
    const s = setup({ roll: async () => fail(429, 'rate_limited', 'Try again in 9 s.', 9) });
    const { res, body } = await s.call('/api/roll', post());
    assert.equal(res.status, 429);
    assert.equal(res.headers.get('retry-after'), '9');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.deepEqual(body, { error: 'rate_limited', message: 'Try again in 9 s.' });
  });

  test('a failure answers with fixed words and leaks nothing', async () => {
    const s = setup({ stats: async () => Promise.reject(new Error('fetch https://rpc.example/?api-key=SECRET failed')) });
    const { res, body } = await s.call('/api/stats');
    assert.equal(res.status, 503);
    assert.equal(JSON.stringify(body).includes('SECRET'), false);
    assert.equal(s.logged.length, 1);
  });

  test('redact removes RPC URLs and keys', () => {
    const url = 'https://rpc.example/?api-key=abc123';
    assert.equal(redact(`{"e":"${url} down"}`, [url, undefined]), '{"e":"<rpc> down"}');
    assert.equal(redact('wss://other/?api-key=abc123&x=1', []), 'wss://other/?api-key=<redacted>&x=1');
  });
});

describe('limits', () => {
  const at = (iso: string) => Date.parse(iso);

  test('a gap per caller and a total per UTC day, kept across a restart', () => {
    const sql = fakeSql();
    let now = at('2026-12-23T23:00:00Z');
    let limits = createLimits(sql, () => now);
    assert.equal(limits.take('roll', 'a', 15_000, 3), 0);
    assert.equal(limits.take('roll', 'a', 15_000, 3), 15);
    assert.equal(limits.take('lookup', 'a', 1_000, 3), 0, 'kinds are separate');
    assert.equal(limits.take('roll', 'b', 15_000, 3), 0);
    now += 15_000;
    limits = createLimits(sql, () => now); // a restart
    assert.equal(limits.take('roll', 'a', 15_000, 3), 0);
    now += 15_000;
    assert.equal(limits.wait('roll', 'c', 3), 3600 - 30, 'the day is used up: wait for midnight');
    assert.equal(limits.take('roll', 'c', 15_000, 3), 3600 - 30);
    now = at('2026-12-24T00:00:00Z');
    assert.equal(limits.take('roll', 'c', 15_000, 3), 0);
  });

  test('asking does not count', () => {
    const sql = fakeSql();
    const limits = createLimits(sql, () => 0);
    for (let i = 0; i < 5; i++) assert.equal(limits.wait('roll', 'a', 1), 0);
    assert.equal(limits.take('roll', 'a', 0, 1), 0);
    assert.notEqual(limits.wait('roll', 'a', 1), 0);
  });
});

describe('history', () => {
  const row = { request: ADDRESS, requester: 'r', demo: true, requestedSlot: 10, vrfSlot: 1, now: 1_000 };
  const answer = { ...row, salt: 's', root: 'r', slotHash: 'h', proof: 'p', randomness: 'x' };

  test('the record with the signature wins whichever is written first, and replays change nothing', async () => {
    const { db } = fakeD1();
    await store.seen(db, { ...row, requestedSlot: null, vrfSlot: null });
    await store.fulfilled(db, { ...answer, signature: null, answerMs: null });
    await store.fulfilled(db, { ...answer, signature: 'sig', answerMs: 400 });
    await store.fulfilled(db, { ...answer, signature: null, answerMs: null });
    await store.fulfilled(db, { ...answer, signature: 'other', answerMs: 800 });
    await store.seen(db, row);
    await store.cancelled(db, ADDRESS);
    await store.drop(db, ADDRESS);
    const saved = (await store.get(db, ADDRESS))!;
    assert.deepEqual([saved.status, saved.fulfill_signature, saved.answer_ms], ['fulfilled', 'sig', 400]);
  });

  test('a request made again at the same address starts clean', async () => {
    const { db } = fakeD1();
    await store.fulfilled(db, { ...answer, signature: 'sig', answerMs: 400 });
    await store.seen(db, { ...row, requestedSlot: 900, vrfSlot: 2, now: 5_000 });
    const saved = (await store.get(db, ADDRESS))!;
    assert.deepEqual(
      [saved.status, saved.fulfill_signature, saved.proof, saved.randomness, saved.created_ms],
      ['pending', null, null, null, 5_000],
    );
  });
});

describe('rpc', () => {
  const answer = (status: number) =>
    new Response(status === 200 ? '{"jsonrpc":"2.0","id":"1","result":7}' : 'slow down', { status });

  test('waits out a 429, gives up in the end, and leaves a rebroadcast alone', async (t) => {
    let statuses: number[] = [];
    let sent = 0;
    t.mock.method(globalThis, 'fetch', async () => (sent++, answer(statuses.shift() ?? 429)));
    const waits: number[] = [];
    const rpc = createRpc('https://rpc.example', async (ms) => void waits.push(ms));

    statuses = [429, 429, 200];
    assert.equal(await rpc.getSlot().send(), 7n);
    assert.deepEqual(waits, [250, 500]);

    sent = 0;
    await assert.rejects(rpc.getBlockHeight().send(), /429/);
    assert.equal(sent, 5);

    sent = 0;
    await assert.rejects(rpc.sendTransaction('AA==' as never, { encoding: 'base64', skipPreflight: true }).send());
    assert.equal(sent, 1);

    sent = 0;
    statuses = [500];
    await assert.rejects(rpc.getEpochInfo().send());
    assert.equal(sent, 1, 'only 429 is retried');
  });
});
