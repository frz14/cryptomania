// Checks public/vrf.js against SHA-256 known answers and against the Merkle-table vectors of
// anthropics/crypto-notes' table-vrf crate (vendor/table-vrf/tests/data/trees.txt): the key from
// the seed at the full 2^20 size, every opening byte for byte, every output, and tampered proofs.
// Run: node test/vrf.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { sha256, hex, unhex, keygen, prove, verify, output, b58decode, b58encode, PROGRAM_ID, requestMessage } from "../public/vrf.js";

const enc = new TextEncoder();
assert.equal(hex(sha256()), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
assert.equal(hex(sha256(enc.encode("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
assert.equal(hex(sha256(enc.encode("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
assert.equal(hex(sha256(enc.encode("a".repeat(1000)))), "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3");
assert.equal(hex(sha256(enc.encode("ab"), enc.encode("c"))), hex(sha256(enc.encode("abc"))), "parts concatenate");
console.log("sha256: known answers pass");

assert.equal(b58encode(b58decode(PROGRAM_ID)), PROGRAM_ID);
assert.equal(b58decode(PROGRAM_ID).length, 32);
assert.equal(b58encode(new Uint8Array(32)), "11111111111111111111111111111111");
{ // interface v2: tag (25) || program id || request || slot hash = 121 bytes
  const req = new Uint8Array(32).fill(1), sh = new Uint8Array(32).fill(2), m = requestMessage(req, sh);
  assert.equal(m.length, 121);
  assert.equal(new TextDecoder().decode(m.subarray(0, 25)), "cryptomania/v2/randomness");
  assert.equal(b58encode(m.subarray(25, 57)), PROGRAM_ID);
  assert.deepEqual([...m.subarray(57, 89)], [...req]);
  assert.deepEqual([...m.subarray(89)], [...sh]);
  assert.throws(() => requestMessage(req), "no slot hash, no message");
}
console.log("base58 and message: pass");

// The Merkle-table section of the crate's vectors: "tree 1 0 x<seed> x<salt||root>", then "open <slot> x<msg> x<output> x<proof>".
const path = new URL("../../vendor/table-vrf/tests/data/trees.txt", import.meta.url);
const lines = readFileSync(path, "utf8").split(/\r?\n/);
const start = lines.findIndex((l) => l.startsWith("tree 1 0 "));
assert.ok(start >= 0, "Merkle-table section");
const [, , , seedHex, pkHex] = lines[start].split(" ");
const opens = [];
for (const l of lines.slice(start + 1)) {
  if (!l.startsWith("open ")) break;
  const [, slot, msg, out, proof] = l.split(" ");
  opens.push({ slot: Number(slot), msg: unhex(msg.slice(1)), out: out.slice(1), proof: unhex(proof.slice(1)) });
}
assert.ok(opens.length > 0);
const pk = unhex(pkHex.slice(1)), salt = pk.slice(0, 16), root = pk.slice(16);

let t = performance.now();
const key = keygen(unhex(seedHex.slice(1)), 20);
assert.equal(hex(key.salt), hex(salt), "salt from seed");
assert.equal(hex(key.root), hex(root), "root over 2^20 leaves");
console.log(`keygen at 2^20 matches the crate's key (${Math.round(performance.now() - t)} ms)`);

for (const o of opens) {
  assert.equal(o.proof.length, 656);
  assert.equal(hex(prove(key, o.slot)), hex(o.proof), `proof of slot ${o.slot}`);
  const r = verify(salt, root, o.slot, o.proof, o.msg);
  assert.ok(r.ok, `verify slot ${o.slot}`);
  assert.equal(r.nodes.length, 21);
  assert.equal(hex(r.output), o.out, `output of slot ${o.slot}`);
}
console.log(`${opens.length} openings: proofs, outputs and verification match the crate`);

// Tampering: any flipped bit of the proof, a wrong slot, a wrong length or another key fails.
const o = opens[0];
for (let bit = 0; bit < 656 * 8; bit += 7) {
  const bad = o.proof.slice();
  bad[bit >> 3] ^= 1 << (bit & 7);
  assert.equal(verify(salt, root, o.slot, bad, o.msg).ok, false, `bit ${bit}`);
}
assert.equal(verify(salt, root, o.slot ^ 1, o.proof, o.msg).ok, false, "neighbour slot");
assert.equal(verify(salt, root, o.slot, o.proof.slice(0, 655), o.msg).ok, false, "short proof");
assert.equal(verify(salt, root, 2 ** 20, o.proof, o.msg).ok, false, "slot out of range");
const otherSalt = salt.slice(); otherSalt[0] ^= 1;
assert.equal(verify(otherSalt, root, o.slot, o.proof, o.msg).ok, false, "other salt");
console.log("tampered proofs, slots, lengths and keys: all rejected");

// The playground's demo size: round trip at 2^10, and a flipped bit at every level breaks it.
t = performance.now();
const demo = keygen(new Uint8Array(32).fill(7), 10);
const ms = performance.now() - t;
for (const slot of [0, 1, 511, 1023]) {
  const proof = prove(demo, slot);
  assert.equal(proof.length, 336);
  const msg = requestMessage(new Uint8Array(32).fill(slot & 255), new Uint8Array(32).fill(9));
  const r = verify(demo.salt, demo.root, slot, proof, msg, 10);
  assert.ok(r.ok);
  assert.equal(hex(r.output), hex(output(demo.salt, demo.root, slot, proof.subarray(0, 16), msg)));
  for (let level = 0; level <= 10; level++) {
    const bad = proof.slice();
    bad[level === 0 ? 3 : 16 + 32 * (level - 1) + 5] ^= 4;
    assert.equal(verify(demo.salt, demo.root, slot, bad, msg, 10).ok, false);
  }
}
console.log(`demo key at 2^10: ${Math.round(ms)} ms, round trips pass, every level's flipped bit fails`);

// The verify page's sample is the crate's first opening, unchanged.
const sample = JSON.parse(readFileSync(new URL("../public/sample.json", import.meta.url), "utf8"));
assert.equal(sample.key, hex(pk));
assert.equal(sample.slot, opens[0].slot);
assert.equal(sample.output, opens[0].out);
assert.equal(sample.proof, hex(opens[0].proof));
assert.equal(hex(verify(salt, root, sample.slot, unhex(sample.proof), unhex(sample.message)).output), sample.output);
console.log("verify page sample: matches the crate's first opening");

// The TypeScript SDK in ../ts builds the same v2 message (skipped if that package isn't installed).
try {
  const sdk = await import("../../ts/src/sdk.ts");
  const req = new Uint8Array(32).map((_, i) => i * 7), sh = new Uint8Array(32).map((_, i) => 255 - i);
  assert.equal(hex(sdk.requestMessage(b58encode(req), sh)), hex(requestMessage(req, sh)));
  assert.equal(sdk.PROGRAM_ID, PROGRAM_ID);
  console.log("message: matches the TypeScript SDK's requestMessage byte for byte");
} catch (e) {
  if (e instanceof assert.AssertionError) throw e;
  console.log("skipped the TypeScript SDK cross-check:", e.message.split("\n")[0]);
}
console.log("all pass");
