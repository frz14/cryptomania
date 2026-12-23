// The site's own API (same origin): oracle stats, recent requests, one request, and the demo roll.
// Values are normalised here, because lamports may arrive as strings and times as seconds, ms or ISO.

/**
 * Fetches JSON. Errors carry .status (0 when the network failed), .code and the API's own sentence as the
 * message ({error: code, message: sentence}), and .retry in seconds when a 429 says when to come back.
 */
async function get(path, init) {
  let r;
  try { r = await fetch(path, { headers: { accept: "application/json" }, ...init }); }
  catch { throw Object.assign(new Error(""), { status: 0 }); }
  let body = null;
  try { body = await r.json(); } catch { /* not JSON: keep null */ }
  if (!r.ok || body == null)
    throw Object.assign(new Error(typeof body?.message === "string" ? body.message : ""), { status: r.status || 0, code: body?.error, retry: Number(r.headers.get("retry-after")) || null });
  return body;
}

const big = (v) => { try { return v == null || v === "" ? null : BigInt(v); } catch { return null; } };
const int = (v) => (v == null || v === "" || !Number.isFinite(Number(v)) ? null : Number(v));
/** A time as ms since 1970, from seconds, ms or an ISO string. */
export const when = (v) => {
  if (v == null || v === "") return null;
  if (typeof v === "number" || /^\d+$/.test(String(v))) { const n = Number(v); return n < 1e12 ? n * 1000 : n; }
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : t;
};
/** 32 bytes as lowercase hex, from hex, base64 or a byte array. */
export function hex32(v) {
  if (!v) return null;
  if (Array.isArray(v) && v.length === 32) return v.map((x) => (x & 255).toString(16).padStart(2, "0")).join("");
  const s = String(v);
  if (/^[0-9a-f]{64}$/i.test(s)) return s.toLowerCase();
  if (/^[A-Za-z0-9+/]{43}=$/.test(s)) { try { return Array.from(atob(s), (c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join(""); } catch { return null; } }
  return null;
}

export const stats = async () => {
  const s = await get("/api/stats");
  return { ...s, stake: big(s.stakeLamports), fee: big(s.feeLamports), penalty: big(s.penaltyLamports), timeout: int(s.timeoutSlots), used: int(s.slotsUsed), total: int(s.slotsTotal) || 1048576,
    answered: int(s.answered), answered24h: int(s.answered24h), medianMs: int(s.medianAnswerMs), online: typeof s.nodeOnline === "boolean" ? s.nodeOnline : null, tick: when(s.lastTickAt) };
};

// One request. The single-request route also carries the proof's inputs as hex (null until answered): oracle, salt, root, slotHash, proof.
export const norm = (q) => ({ ...q, requestedSlot: int(q.requestedSlot), vrfSlot: int(q.vrfSlot), randomness: hex32(q.randomness), answerMs: int(q.answerMs), at: when(q.fulfilledAt), demo: !!q.demo });
export const requests = async (limit = 50) => { const a = await get(`/api/requests?limit=${limit}`); return Array.isArray(a) ? a.map(norm) : []; };
export const request = async (address) => norm(await get(`/api/request/${encodeURIComponent(address)}`));
export const roll = () => get("/api/roll", { method: "POST" });

// ---------- formatting ----------
const n = (x, d = 0) => Number(x).toLocaleString("en-US", { maximumFractionDigits: d });
export const count = (x) => n(x);
/** Lamports as SOL, at most `digits` decimals, trailing zeros dropped: 1 SOL, 0.0001 SOL. */
export function sol(lamports, digits = 4) {
  if (lamports == null) return null;
  const whole = lamports / 1000000000n, frac = String(lamports % 1000000000n).padStart(9, "0").slice(0, digits).replace(/0+$/, "");
  return n(Number(whole)) + (frac ? "." + frac : "") + "\u00a0SOL";
}
/** A duration: 840 ms, 2.4 s, 1 min 12 s. */
export function dur(ms) {
  if (ms == null) return null;
  if (ms < 1000) return Math.round(ms) + "\u00a0ms";
  if (ms < 60000) return (ms < 10000 ? (ms / 1000).toFixed(1) : Math.round(ms / 1000)) + "\u00a0s";
  const s = Math.round((ms % 60000) / 1000);
  return Math.floor(ms / 60000) + "\u00a0min" + (s ? " " + s + "\u00a0s" : "");
}
/** Time since: 12 s ago, 4 min ago, 3 h ago, 2 days ago. */
export function ago(t, now = Date.now()) {
  if (t == null) return null;
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return s + "\u00a0s ago";
  if (s < 3600) return Math.floor(s / 60) + "\u00a0min ago";
  if (s < 86400) return Math.floor(s / 3600) + "\u00a0h ago";
  const d = Math.floor(s / 86400);
  return d + (d === 1 ? "\u00a0day ago" : "\u00a0days ago");
}
export const short = (s, a = 4, b = 4) => (s && s.length > a + b + 1 ? s.slice(0, a) + "\u2026" + s.slice(-b) : s || "");
export const explorer = (kind, id) => `https://explorer.solana.com/${kind}/${id}?cluster=devnet`;
export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
