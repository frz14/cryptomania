// Reads from Solana devnet in the browser: a request account, and the proof inside its Fulfill
// transaction. Used by the verify page and by the live roll on the landing page.
import { b58decode, PROGRAM_ID } from "./vrf.js";

export const RPC = "https://api.devnet.solana.com";
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function rpc(method, params) {
  let r;
  try {
    r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  } catch {
    throw new Error("Couldn't reach Solana devnet from this browser. Check your connection and try again.");
  }
  if (r.status === 429) throw Object.assign(new Error("Devnet's public RPC is rate-limiting this browser. Wait a few seconds and try again."), { status: 429 });
  if (!r.ok) throw new Error(`Devnet's RPC answered with an error (${r.status}). Try again in a moment.`);
  const j = await r.json();
  if (j.error) throw new Error(`Devnet's RPC refused the call: ${j.error.message}`);
  return j.result;
}

/**
 * A request account of interface v2 (656 bytes, "CMREQST2"), or null if nothing lives there.
 * Throws if the account exists but isn't a Cryptomania request.
 */
export async function readRequest(address) {
  const info = await rpc("getAccountInfo", [address, { encoding: "base64", commitment: "confirmed" }]);
  if (!info.value) return null;
  const d = b64(info.value.data[0]);
  if (info.value.owner !== PROGRAM_ID || d.length !== 656 || new TextDecoder().decode(d.subarray(0, 8)) !== "CMREQST2")
    throw Object.assign(new Error("That account exists, but it isn't a Cryptomania request."), { notRequest: true });
  const v = new DataView(d.buffer);
  return {
    salt: d.slice(104, 120), root: d.slice(120, 152), slot: v.getUint32(152, true), status: d[156],
    landed: v.getBigUint64(160, true), deadline: v.getBigUint64(184, true), randomness: d.slice(192, 224), slotHash: d.slice(624, 656),
  };
}

// The Fulfill instruction of this request in a transaction: program CMAJ…, data 5 || proof (656), second account the request.
export function findProof(tx, request) {
  const m = tx.transaction.message, loaded = tx.meta?.loadedAddresses || {};
  const keys = [...m.accountKeys, ...(loaded.writable || []), ...(loaded.readonly || [])];
  const ixs = [...m.instructions, ...(tx.meta?.innerInstructions || []).flatMap((x) => x.instructions)];
  for (const ix of ixs) {
    if (keys[ix.programIdIndex] !== PROGRAM_ID || keys[ix.accounts[1]] !== request) continue;
    const data = b58decode(ix.data);
    if (data[0] === 5 && data.length === 657) return data.slice(1);
  }
  return null;
}

export const getTx = (sig) => rpc("getTransaction", [sig, { encoding: "json", maxSupportedTransactionVersion: 0, commitment: "confirmed" }]);

/** The proof from the request's Fulfill transaction: the known signature first, else its 100 most recent. */
export async function fetchProof(address, knownSig) {
  if (knownSig) {
    const tx = await getTx(knownSig);
    const proof = tx && findProof(tx, address);
    if (proof) return { proof, sig: knownSig };
  }
  let before;
  for (let page = 0; page < 4; page++) { // newest first, 25 at a time
    const sigs = await rpc("getSignaturesForAddress", [address, { limit: 25, commitment: "confirmed", ...(before && { before }) }]);
    for (const s of sigs) {
      if (s.err || s.signature === knownSig) continue;
      const tx = await getTx(s.signature);
      const proof = tx && findProof(tx, address);
      if (proof) return { proof, sig: s.signature };
    }
    if (sigs.length < 25) break;
    before = sigs[sigs.length - 1].signature;
  }
  return null;
}
