import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { address, generateKeyPairSigner, type Address, type Instruction, type TransactionSigner } from '@solana/kit';

import {
  fetchOracle,
  fetchRequest,
  findOraclePda,
  initOracleIx,
  prepareRequest,
  programErrorCode,
  sendInstructions,
  transferIx,
  type Callback,
  type Limits,
} from '../src/sdk.ts';
import { MerkleTable } from '../src/vrf.ts';
import type { Svm } from './svm.ts';

export const SOL = 1_000_000_000n;
export const TERMS = { fee: 2_000_000n, penalty: 5_000_000n, timeout: 100n };
export const MEMO_PROGRAM = address('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr');
export const newTable = () => MerkleTable.fromSeed(randomBytes(32));

export async function funded(svm: Svm) {
  const signer = await generateKeyPairSigner();
  await svm.airdrop(signer.address, 10n * SOL);
  return signer;
}

export const send = (svm: Svm, payer: TransactionSigner, ...instructions: Instruction[]) =>
  sendInstructions(svm.rpc, payer, instructions, { pollMs: 5 });

export async function rejects(promise: Promise<unknown>, code: number) {
  await assert.rejects(promise, (error) => {
    assert.equal(programErrorCode(error), code, `expected program error ${code}, got ${(error as Error).message}`);
    return true;
  });
}

/** An initialised oracle holding `stake` lamports above its rent. */
export async function newOracle(svm: Svm, table: MerkleTable, stake = SOL, terms = TERMS) {
  const authority = await funded(svm);
  const oracle = await findOraclePda(authority.address);
  await send(
    svm,
    authority,
    initOracleIx({ authority, oracle, publicKey: table.publicKey(), ...terms }),
    ...(stake ? [transferIx(authority, oracle, stake)] : []),
  );
  const read = async () => (await fetchOracle(svm.rpc, oracle))!;
  return { authority, oracle, read };
}

type RequestOptions = { requester?: TransactionSigner; seed?: Uint8Array; callback?: Callback } & Partial<Limits>;

export async function newRequest(svm: Svm, oracle: Address, options: RequestOptions = {}) {
  const requester = options.requester ?? (await funded(svm));
  const seed = options.seed ?? new Uint8Array(randomBytes(32));
  const { request, instruction } = await prepareRequest(svm.rpc, { ...options, requester, oracle, seed });
  await send(svm, requester, instruction);
  const read = async () => (await fetchRequest(svm.rpc, request))!;
  return { requester, request, seed, read };
}
