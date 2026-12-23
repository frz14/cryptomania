// Loading and creating secret files. Node only. Error messages never quote a file's contents.
import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

import { createKeyPairSignerFromBytes, type KeyPairSigner } from '@solana/kit';

import { SEED_BYTES } from './vrf.ts';

function read(path: string): Buffer {
  try {
    return readFileSync(path);
  } catch (error) {
    throw new Error(`cannot read ${path} (${(error as NodeJS.ErrnoException).code})`);
  }
}

/** A keypair in the Solana CLI format: a JSON array of 64 bytes. */
export async function loadSigner(path: string): Promise<KeyPairSigner> {
  const text = read(path).toString('utf8');
  let bytes: unknown;
  try {
    bytes = JSON.parse(text);
  } catch {
    bytes = null; // the parser's message would quote the file
  }
  if (!Array.isArray(bytes) || bytes.length !== 64) {
    throw new Error(`${path} is not a keypair file (a JSON array of 64 bytes, as solana-keygen writes)`);
  }
  return createKeyPairSignerFromBytes(Uint8Array.from(bytes));
}

export function loadSeed(path: string): Uint8Array {
  const seed = read(path);
  if (seed.length !== SEED_BYTES) throw new Error(`${path} is not a seed file (exactly ${SEED_BYTES} raw bytes)`);
  return new Uint8Array(seed);
}

/** Writes a new random seed. Never overwrites: losing a seed means its pending requests cannot be served. */
export function createSeedFile(path: string): void {
  try {
    writeFileSync(path, randomBytes(SEED_BYTES), { flag: 'wx', mode: 0o600 });
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new Error(code === 'EEXIST' ? `${path} already exists; a seed file is never overwritten` : `cannot write ${path} (${code})`);
  }
}
