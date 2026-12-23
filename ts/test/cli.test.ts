// The CLI and the oracle process, run as real subprocesses against the LiteSVM RPC.
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { address, createKeyPairSignerFromBytes } from '@solana/kit';

import { fetchRequest, requestMessage, waitForRandomness } from '../src/sdk.ts';
import { MerkleTable } from '../src/vrf.ts';
import { SOL, funded, newRequest } from './helpers.ts';
import { startSvm, type Svm } from './svm.ts';

const root = fileURLToPath(new URL('..', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'cryptomania-'));
const file = (name: string) => join(dir, name);
let svm: Svm;
before(async () => {
  svm = await startSvm();
});
after(async () => {
  await svm?.stop();
  rmSync(dir, { recursive: true, force: true });
});

/** A throwaway keypair file in the Solana CLI format, funded. */
async function keypairFile(name: string) {
  const { privateKey } = generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' });
  const bytes = Buffer.concat([Buffer.from(jwk.d!, 'base64url'), Buffer.from(jwk.x!, 'base64url')]);
  writeFileSync(file(name), JSON.stringify([...bytes]));
  const { address: who } = await createKeyPairSignerFromBytes(bytes);
  await svm.airdrop(who, 10n * SOL);
  return { path: file(name), address: who };
}

async function cli(...args: string[]) {
  const { stdout } = await promisify(execFile)(process.execPath, ['src/cli.ts', ...args, '--rpc', svm.url], { cwd: root });
  return stdout;
}

async function fails(pattern: RegExp, ...args: string[]) {
  await assert.rejects(cli(...args), (error: any) => {
    assert.equal(error.code, 1);
    assert.match(error.stderr, pattern);
    return true;
  });
}

const field = (out: string, name: string) => {
  const found = new RegExp(`"${name}": "?([^",\\n]+)"?`).exec(out);
  assert.ok(found, `no ${name} in ${out}`);
  return found[1];
};

describe('cli and oracle process', () => {
  test('a whole life: keygen, oracle, request, fulfil, verify, close, cancel, rotate', async () => {
    const authority = await keypairFile('authority.json');
    const requester = await keypairFile('requester.json');
    const seed = file('seed.bin');

    const made = await cli('keygen', '--out', seed);
    const publicKey = field(made, 'publicKey');
    const secret = readFileSync(seed);
    assert.equal(secret.length, 32);
    assert.ok(!made.includes(secret.toString('hex')));
    await fails(/never overwritten/, 'keygen', '--out', seed);
    assert.deepEqual(readFileSync(seed), secret);

    const terms = ['--fee', '2000000', '--penalty', '5000000', '--timeout', '100'];
    const init = await cli('init-oracle', '--authority', authority.path, '--seed', seed, ...terms, '--stake', String(SOL));
    const oracle = field(init, 'oracle');
    await cli('set-terms', '--authority', authority.path, ...terms);
    assert.equal(field(await cli('show', oracle), 'type'), 'oracle');

    await fails(/TermsChanged \(6015\)/, 'request', '--payer', requester.path, '--oracle', oracle, '--max-fee', '1');
    const asked = await cli('request', '--payer', requester.path, '--oracle', oracle);
    const request = field(asked, 'request');
    assert.equal(field(asked, 'maxFee'), '2000000');
    await fails(/TooEarly \(6007\): the deadline has not passed/, 'cancel', request, '--payer', requester.path);
    await fails(/StillPending \(6008\)/, 'close', request, '--payer', requester.path);
    await fails(/not fulfilled/, 'verify', request);

    const done = await cli('fulfill', request, '--payer', requester.path, '--seed', seed);
    const randomness = field(done, 'randomness');
    const table = MerkleTable.fromSeed(new Uint8Array(secret));
    assert.equal(Buffer.from(table.publicKey()).toString('hex'), publicKey);
    const { slotHash } = (await fetchRequest(svm.rpc, address(request)))!;
    // The refused request above used no slot, so this is slot 0.
    assert.equal(randomness, Buffer.from(table.evaluate(0, requestMessage(address(request), slotHash))).toString('hex'));
    assert.equal(field(await cli('show', oracle), 'root'), publicKey.slice(32));
    const checked = await cli('verify', request);
    assert.equal(field(checked, 'verified'), 'true');
    assert.equal(field(checked, 'randomness'), randomness);
    assert.equal(field(await cli('show', request), 'status'), 'fulfilled');
    await cli('close', request, '--payer', requester.path);
    await fails(/no account/, 'show', request);

    const second = field(await cli('request', '--payer', requester.path, '--oracle', oracle), 'request');
    await svm.warp(svm.slot() + 101n);
    await cli('cancel', second, '--payer', requester.path);
    assert.equal(field(await cli('show', second), 'status'), 'cancelled');

    await fails(/KeyReused \(6017\)/, 'rotate-key', '--authority', authority.path, '--seed', seed);
    await cli('keygen', '--out', file('seed2.bin'));
    await cli('rotate-key', '--authority', authority.path, '--seed', file('seed2.bin'));

    await fails(/whole number/, 'withdraw', '--authority', authority.path, '--amount', '1.5');
    await fails(/BelowLocked \(6013\)/, 'withdraw', '--authority', authority.path, '--amount', String(2n * SOL));
    await cli('withdraw', '--authority', authority.path, '--amount', '1000');
    await fails(/unknown command/, 'constructor');
  });

  test('a bad keypair or seed file is reported without quoting it', async () => {
    writeFileSync(file('bad.json'), '[12,34,SECRETSECRET');
    await assert.rejects(cli('cancel', '11111111111111111111111111111111', '--payer', file('bad.json')), (error: any) => {
      assert.match(error.stderr, /not a keypair file/);
      assert.ok(!error.stderr.includes('SECRET'));
      return true;
    });
    writeFileSync(file('short.bin'), 'SECRETSECRET');
    const authority = await keypairFile('other.json');
    await assert.rejects(cli('rotate-key', '--authority', authority.path, '--seed', file('short.bin')), (error: any) => {
      assert.match(error.stderr, /not a seed file/);
      assert.ok(!error.stderr.includes('SECRET'));
      return true;
    });
  });

  test('the oracle process serves a request and logs JSON without secrets', async () => {
    const authority = await keypairFile('node-authority.json');
    const payer = await keypairFile('node-payer.json');
    const seed = file('node-seed.bin');
    await cli('keygen', '--out', seed);
    const init = await cli(
      'init-oracle', '--authority', authority.path, '--seed', seed,
      '--fee', '2000000', '--penalty', '5000000', '--timeout', '400', '--stake', String(SOL),
    );
    const oracle = address(field(init, 'oracle'));

    const rpc = `${svm.url}/?api-key=DONTLOGME`;
    const child = spawn(
      process.execPath,
      ['src/oracle-main.ts', '--authority', authority.address, '--poll-ms', '100'],
      { cwd: root, env: { ...process.env, CRYPTOMANIA_RPC: rpc, CRYPTOMANIA_SEEDS: seed, CRYPTOMANIA_PAYER: payer.path } },
    );
    let out = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (out += d));
    try {
      const r = await newRequest(svm, oracle, { requester: await funded(svm) });
      await waitForRandomness(svm.rpc, r.request, { timeoutMs: 40_000, pollMs: 100 });
      while (!out.includes('"fulfilled"')) await new Promise((resolve) => setTimeout(resolve, 50));
      assert.equal((await fetchRequest(svm.rpc, r.request))!.vrfSlot, 0);
    } finally {
      child.kill();
    }
    const events = out.trim().split('\n').map((line) => JSON.parse(line).event);
    assert.deepEqual(events.slice(0, 2), ['key_loaded', 'started']);
    assert.ok(events.includes('fulfilled'));
    assert.ok(!events.includes('rpc_error'), out);
    assert.ok(!out.includes('DONTLOGME'));
    for (const encoding of ['hex', 'base64'] as const) assert.ok(!out.includes(readFileSync(seed).toString(encoding)));

    // An error that quotes the URL must not carry its key into the log.
    const bad = promisify(execFile)(process.execPath, ['src/oracle-main.ts', '--authority', authority.address], {
      cwd: root,
      env: { ...process.env, CRYPTOMANIA_RPC: 'nowhere?api-key=DONTLOGME', CRYPTOMANIA_SEEDS: seed, CRYPTOMANIA_PAYER: payer.path },
    });
    await assert.rejects(bad, (error: any) => {
      assert.match(error.stdout, /"event":"fatal".*<rpc>/);
      assert.ok(!(error.stdout + error.stderr).includes('DONTLOGME'));
      return true;
    });
  });
});
