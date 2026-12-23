import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { before, describe, test } from 'node:test';

import { MerkleTable, PROOF_BYTES, SLOTS, verify } from '../src/vrf.ts';

const bytes = (field: string) => {
  assert.ok(field.startsWith('x'));
  return new Uint8Array(Buffer.from(field.slice(1), 'hex'));
};

// trees.txt: "tree 1 0 x<seed> x<key>" then "open <slot> x<message> x<output> x<proof>".
// The first tree is the Merkle table; the later ones are chain trees we do not implement.
const lines = readFileSync(new URL('../../vendor/table-vrf/tests/data/trees.txt', import.meta.url), 'utf8').split('\n');
const header = lines[0].trim().split(' ');
assert.deepEqual(header.slice(0, 3), ['tree', '1', '0']);
const end = lines.findIndex((l, i) => i > 0 && l.startsWith('tree'));
const openings = lines.slice(1, end).map((line) => {
  const [tag, slot, message, output, proof] = line.trim().split(' ');
  assert.equal(tag, 'open');
  return { slot: Number(slot), message: bytes(message), output: bytes(output), proof: bytes(proof) };
});

describe('Merkle table against the Rust crate vectors', () => {
  let table: MerkleTable;
  before(() => {
    const start = performance.now();
    table = MerkleTable.fromSeed(bytes(header[3]));
    console.log(`# key generation: ${((performance.now() - start) / 1000).toFixed(2)} s`);
  });

  test('public key bytes match', () => {
    assert.deepEqual(table.publicKey(), bytes(header[4]));
  });

  test('every opening: proof bytes, output and verification match', () => {
    assert.ok(openings.length >= 30);
    for (const o of openings) {
      assert.deepEqual(table.evaluate(o.slot, o.message), o.output, `evaluate slot ${o.slot}`);
      assert.deepEqual(table.prove(o.slot), o.proof, `prove slot ${o.slot}`);
      assert.deepEqual(verify(table.salt, table.root, o.slot, o.proof, o.message), o.output, `verify slot ${o.slot}`);
    }
  });

  test('first and last slot round trip', () => {
    for (const slot of [0, 1023, 1024, SLOTS - 1]) {
      const message = new Uint8Array([1, 2, 3]);
      assert.deepEqual(verify(table.salt, table.root, slot, table.prove(slot), message), table.evaluate(slot, message));
    }
  });

  test('a flipped bit in the proof, slot, root or salt is rejected', () => {
    const o = openings[1];
    const flip = (b: Uint8Array, bit: number) => {
      const c = b.slice();
      c[bit >> 3] ^= 1 << (bit & 7);
      return c;
    };
    // One bit in every byte of the proof covers the secret and all twenty siblings.
    for (let i = 0; i < PROOF_BYTES; i++) {
      assert.equal(verify(table.salt, table.root, o.slot, flip(o.proof, 8 * i + (i % 8)), o.message), null, `proof byte ${i}`);
    }
    for (let bit = 0; bit < 32; bit++) {
      assert.equal(verify(table.salt, table.root, (o.slot ^ (1 << bit)) >>> 0, o.proof, o.message), null, `slot bit ${bit}`);
    }
    for (let bit = 0; bit < 256; bit += 7) assert.equal(verify(table.salt, flip(table.root, bit), o.slot, o.proof, o.message), null);
    for (let bit = 0; bit < 128; bit += 7) assert.equal(verify(flip(table.salt, bit), table.root, o.slot, o.proof, o.message), null);
  });

  test('wrong lengths and slots out of range are rejected', () => {
    const o = openings[0];
    assert.equal(verify(table.salt, table.root, o.slot, o.proof.subarray(1), o.message), null);
    assert.equal(verify(table.salt, table.root, o.slot, new Uint8Array(PROOF_BYTES + 1), o.message), null);
    assert.equal(verify(table.salt.subarray(1), table.root, o.slot, o.proof, o.message), null);
    assert.equal(verify(table.salt, table.root.subarray(1), o.slot, o.proof, o.message), null);
    for (const slot of [-1, SLOTS, 1.5, NaN]) {
      assert.equal(verify(table.salt, table.root, slot, o.proof, o.message), null);
      assert.throws(() => table.prove(slot), RangeError);
      assert.throws(() => table.evaluate(slot, o.message), RangeError);
    }
    assert.throws(() => MerkleTable.fromSeed(new Uint8Array(31)));
  });

  test('another message gives another output from the same proof', () => {
    const o = openings[2];
    const other = verify(table.salt, table.root, o.slot, o.proof, new Uint8Array([...o.message, 0]));
    assert.ok(other);
    assert.notDeepEqual(other, o.output);
  });

  test('the seed does not show when a table is printed', () => {
    assert.equal(JSON.stringify(Object.keys(table)), '["salt","root"]');
  });
});
