// The Merkle-table VRF of anthropics/crypto-notes, note 000013 (the `table` scheme of its
// table-vrf crate), for the browser: SHA-256, key generation, proving and verifying.
// Byte layout as in INTERFACE.md. test/vrf.test.mjs checks it against the crate's own vectors.

// SHA-256. The round constants are the fractional parts of the cube roots of the first 64 primes,
// the initial state those of the square roots of the first 8.
const K = new Uint32Array(64), IV = new Uint32Array(8), W = new Uint32Array(64);
for (let p = 2, n = 0; n < 64; p++) {
  let prime = true;
  for (let d = 2; d * d <= p; d++) if (p % d === 0) { prime = false; break; }
  if (!prime) continue;
  if (n < 8) IV[n] = (Math.sqrt(p) % 1) * 2 ** 32;
  K[n++] = (Math.cbrt(p) % 1) * 2 ** 32;
}
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

function compress(H, v, at) {
  for (let i = 0; i < 16; i++) W[i] = v.getUint32(at + 4 * i);
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15], y = W[i - 2];
    W[i] = W[i - 16] + (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) + W[i - 7] + (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10));
  }
  let [a, b, c, d, e, f, g, h] = H;
  for (let i = 0; i < 64; i++) {
    const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
    const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
}

/** SHA-256 of the parts, concatenated. */
export function sha256(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const buf = new Uint8Array(Math.ceil((n + 9) / 64) * 64);
  let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  buf[n] = 0x80;
  const v = new DataView(buf.buffer);
  v.setUint32(buf.length - 8, Math.floor(n / 2 ** 29));
  v.setUint32(buf.length - 4, (n * 8) >>> 0);
  const H = IV.slice();
  for (let at = 0; at < buf.length; at += 64) compress(H, v, at);
  const out = new Uint8Array(32), ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(4 * i, H[i]);
  return out;
}

// ---------- bytes ----------
export const be32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
const be64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (s) => Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16));
export const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/** Base58 to bytes. Throws on a character outside the alphabet. */
export function b58decode(s) {
  let n = 0n;
  for (const ch of s) {
    const i = B58.indexOf(ch);
    if (i < 0) throw new Error("not base58");
    n = n * 58n + BigInt(i);
  }
  const out = [];
  for (; n > 0n; n >>= 8n) out.unshift(Number(n & 255n));
  for (const ch of s) { if (ch !== "1") break; out.unshift(0); }
  return Uint8Array.from(out);
}
export function b58encode(b) {
  let n = 0n, s = "";
  for (const x of b) n = (n << 8n) | BigInt(x);
  for (; n > 0n; n /= 58n) s = B58[Number(n % 58n)] + s;
  for (const x of b) { if (x !== 0) break; s = "1" + s; }
  return s;
}

// ---------- the Merkle table ----------
export const PROGRAM_ID = "CMAJcfq5BG2175jLtnQ5uFgvGNw9g1ahGss2teqSfdtK";
export const HEIGHT = 20; // real keys: 2^20 slots, 656-byte proofs
const TAG = new TextEncoder().encode("cryptomania/v2/randomness");

/** The 121-byte message of a request (interface v2): tag, program id, request address, and the
 *  hash of the slot the request landed in (stored in the request account at offset 624). */
export const requestMessage = (request, slotHash, program = b58decode(PROGRAM_ID)) => {
  if (request.length !== 32 || slotHash?.length !== 32) throw new Error("a request address and a slot hash are 32 bytes each");
  const m = new Uint8Array(121);
  m.set(TAG, 0); m.set(program, 25); m.set(request, 57); m.set(slotHash, 89);
  return m;
};

const secretOf = (seed, slot) => sha256(be32(2), seed, be32(slot)).slice(0, 16);
const leafOf = (salt, slot, secret) => sha256(be32(4), salt, be32(slot), secret);
const parentOf = (left, right) => sha256(be32(5), left, right);

/** The owner's side: a key of 2^height slots from a 32-byte seed. levels[l] holds level l's nodes, 32 bytes each. */
export function keygen(seed, height = HEIGHT) {
  const salt = sha256(be32(1), seed).slice(0, 16);
  let count = 2 ** height, level = new Uint8Array(32 * count);
  for (let s = 0; s < count; s++) level.set(leafOf(salt, s, secretOf(seed, s)), 32 * s);
  const levels = [level];
  for (; count > 1; count /= 2) {
    const up = new Uint8Array(16 * count);
    for (let i = 0; i < count; i += 2) up.set(parentOf(level.subarray(32 * i, 32 * i + 32), level.subarray(32 * i + 32, 32 * i + 64)), 16 * i);
    levels.push(level = up);
  }
  return { seed, height, salt, root: level.slice(0, 32), levels };
}

/** The opening of a slot: its 16-byte secret, then one sibling per level from the leaf up. */
export function prove(key, slot) {
  const proof = new Uint8Array(16 + 32 * key.height);
  proof.set(secretOf(key.seed, slot), 0);
  for (let l = 0, i = slot; l < key.height; l++, i >>>= 1) {
    const j = i ^ 1;
    proof.set(key.levels[l].subarray(32 * j, 32 * j + 32), 16 + 32 * l);
  }
  return proof;
}

/** Output of a slot on a message, given its secret. */
export const output = (salt, root, slot, secret, message) =>
  sha256(be32(6), salt, root, be32(slot), be32(1), secret, be64(message.length), message);

/**
 * The verifier, as the program runs it. Returns every node of the climb (leaf first, then one per level),
 * whether the last one is the root, and the randomness if it is.
 */
export function verify(salt, root, slot, proof, message, height = HEIGHT) {
  if (proof.length !== 16 + 32 * height || !Number.isInteger(slot) || slot < 0 || slot >= 2 ** height) return { ok: false, nodes: [], output: null };
  const secret = proof.subarray(0, 16);
  let node = leafOf(salt, slot, secret);
  const nodes = [node];
  for (let l = 0, i = slot; l < height; l++, i >>>= 1) {
    const sib = proof.subarray(16 + 32 * l, 48 + 32 * l);
    node = i % 2 === 0 ? parentOf(node, sib) : parentOf(sib, node);
    nodes.push(node);
  }
  const ok = equal(node, root);
  return { ok, nodes, output: ok ? output(salt, root, slot, secret, message) : null };
}
