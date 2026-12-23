// The Merkle-table VRF of anthropics/crypto-notes note 000013, ported from
// vendor/table-vrf/src/{hash,table,merkle}.rs and checked against its tests/data/trees.txt.
// Browser-safe: no Node APIs. Byte layouts are in ../../INTERFACE.md.
import { sha256 } from '@noble/hashes/sha2.js';

export const HEIGHT = 20;
export const SLOTS = 1 << HEIGHT;
export const PROOF_BYTES = 16 + 32 * HEIGHT;
export const PUBLIC_KEY_BYTES = 48;
export const SEED_BYTES = 32;

// A proof rebuilds one subtree of 1024 slots; the ten levels above are cached (64 KiB).
const SUB_HEIGHT = 10;
const SUB = 1 << SUB_HEIGHT;

const SALT = 1;
const SECRET = 2;
const LEAF = 4;
const PARENT = 5;
const OUTPUT = 6;

function be32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
}

function be64(n: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

function H(...parts: Uint8Array[]): Uint8Array {
  const h = sha256.create();
  for (const p of parts) h.update(p);
  return h.digest();
}

const isSlot = (slot: number) => Number.isInteger(slot) && slot >= 0 && slot < SLOTS;

function output(salt: Uint8Array, root: Uint8Array, slot: number, secret: Uint8Array, message: Uint8Array) {
  return H(be32(OUTPUT), salt, root, be32(slot), be32(1), secret, be64(message.length), message);
}

/** Checks that `proof` opens `slot` under (salt, root). Returns the output on `message`, or null. */
export function verify(
  salt: Uint8Array,
  root: Uint8Array,
  slot: number,
  proof: Uint8Array,
  message: Uint8Array,
): Uint8Array | null {
  if (salt.length !== 16 || root.length !== 32 || proof.length !== PROOF_BYTES || !isSlot(slot)) return null;
  const secret = proof.subarray(0, 16);
  let node = H(be32(LEAF), salt, be32(slot), secret);
  for (let level = 0, index = slot; level < HEIGHT; level++, index >>>= 1) {
    const sibling = proof.subarray(16 + 32 * level, 48 + 32 * level);
    node = index % 2 === 0 ? H(be32(PARENT), node, sibling) : H(be32(PARENT), sibling, node);
  }
  if (!node.every((b, i) => b === root[i])) return null;
  return output(salt, root, slot, secret, message);
}

// Key generation hashes about three million times, so it reuses one hasher and fixed input buffers.
const EMPTY = sha256.create();
const work = sha256.create();
function hashInto(input: Uint8Array, out: Uint8Array) {
  EMPTY._cloneInto(work);
  work.update(input);
  work.digestInto(out);
}

/** Fills the parents of an array of 2n-1 nodes whose first n are leaves; node n+k sits over 2k, 2k+1. */
function fillParents(nodes: Uint8Array, n: number) {
  const input = new Uint8Array(68);
  input.set(be32(PARENT));
  for (let k = 0; k < n - 1; k++) {
    input.set(nodes.subarray(64 * k, 64 * k + 64), 4);
    hashInto(input, nodes.subarray(32 * (n + k), 32 * (n + k + 1)));
  }
}

function writeSiblings(nodes: Uint8Array, n: number, leaf: number, out: Uint8Array, at: number) {
  for (let node = leaf, o = at; node < 2 * n - 2; node = n + (node >>> 1), o += 32) {
    out.set(nodes.subarray(32 * (node ^ 1), 32 * (node ^ 1) + 32), o);
  }
}

/** The tree over the SUB slots that start at `index * SUB`. */
function subtree(seed: Uint8Array, salt: Uint8Array, index: number): Uint8Array {
  const nodes = new Uint8Array(32 * (2 * SUB - 1));
  const secretIn = new Uint8Array(40);
  secretIn.set(be32(SECRET));
  secretIn.set(seed, 4);
  const leafIn = new Uint8Array(40);
  leafIn.set(be32(LEAF));
  leafIn.set(salt, 4);
  const secretView = new DataView(secretIn.buffer);
  const leafView = new DataView(leafIn.buffer);
  const digest = new Uint8Array(32);
  for (let i = 0; i < SUB; i++) {
    const slot = index * SUB + i;
    secretView.setUint32(36, slot);
    hashInto(secretIn, digest);
    leafView.setUint32(20, slot);
    leafIn.set(digest.subarray(0, 16), 24);
    hashInto(leafIn, nodes.subarray(32 * i, 32 * i + 32));
  }
  fillParents(nodes, SUB);
  return nodes;
}

/**
 * The owner's side of a key. The 32-byte seed is the whole secret: anyone holding it knows every
 * output in advance. One seed must serve only one key, because reusing it replays opened slots.
 */
export class MerkleTable {
  readonly salt: Uint8Array;
  readonly root: Uint8Array;
  #seed: Uint8Array;
  #top: Uint8Array;

  private constructor(seed: Uint8Array, salt: Uint8Array, top: Uint8Array) {
    this.#seed = seed;
    this.#top = top;
    this.salt = salt;
    this.root = top.slice(-32);
  }

  /** Derives the key from a seed, which hashes the whole table (a few seconds). */
  static fromSeed(seed32: Uint8Array): MerkleTable {
    if (seed32.length !== SEED_BYTES) throw new Error('a seed is exactly 32 bytes');
    const seed = seed32.slice();
    const salt = H(be32(SALT), seed).slice(0, 16);
    const top = new Uint8Array(32 * (2 * SUB - 1));
    for (let i = 0; i < SUB; i++) top.set(subtree(seed, salt, i).subarray(-32), 32 * i);
    fillParents(top, SUB);
    return new MerkleTable(seed, salt, top);
  }

  /** salt (16) then root (32). */
  publicKey(): Uint8Array {
    const key = new Uint8Array(PUBLIC_KEY_BYTES);
    key.set(this.salt);
    key.set(this.root, 16);
    return key;
  }

  #secret(slot: number): Uint8Array {
    if (!isSlot(slot)) throw new RangeError(`slot must be an integer from 0 to ${SLOTS - 1}`);
    return H(be32(SECRET), this.#seed, be32(slot)).slice(0, 16);
  }

  /** Opens a slot. The proof reveals that slot's secret and no other. */
  prove(slot: number): Uint8Array {
    const secret = this.#secret(slot);
    const proof = new Uint8Array(PROOF_BYTES);
    proof.set(secret);
    const index = slot >>> SUB_HEIGHT;
    writeSiblings(subtree(this.#seed, this.salt, index), SUB, slot % SUB, proof, 16);
    writeSiblings(this.#top, SUB, index, proof, 16 + 32 * SUB_HEIGHT);
    return proof;
  }

  evaluate(slot: number, message: Uint8Array): Uint8Array {
    return output(this.salt, this.root, slot, this.#secret(slot), message);
  }
}
