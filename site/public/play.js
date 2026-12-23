// The landing hero. The seal is the oracle's key drawn as a tree: 1,048,576 secrets on the rim, the root in
// the middle, and the root's square shows a roll's 256 random bits. It replays the latest devnet rolls;
// "Try a live roll" asks the API for a real request (the demo wallet pays), waits for the oracle, then
// fetches the proof from devnet and checks it again in this browser. If the API can't roll, the same
// check runs on a demo key made in the browser, and the page says so.
import { verify, requestMessage, keygen, prove, hex, unhex, b58decode, sha256 } from "./vrf.js";
import * as api from "./api.js";
import { readRequest, fetchProof } from "./chain.js";

const $ = (id) => document.getElementById(id);
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
const NS = "http://www.w3.org/2000/svg";
const el = (tag, attrs = {}, vars = {}) => {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  for (const k in vars) e.style.setProperty(k, vars[k]); // CSSOM, so the CSP needs no inline styles
  return e;
};
const svg = $("sealSvg"), seal = $("seal"), tryBtn = $("try"), live = $("live");
const say = (t) => (live.textContent = t);

// ---------- the seal, drawn once: 8 levels of branches, then a reeded rim for the 12 levels too fine to draw ----------
const C = 500, D = 8, RIM = 446, BOX = 176;
const R = (d) => 150 + ((d - 1) * 250) / (D - 1);
const A = (d, i) => ((-90 + ((i + 0.5) / 2 ** d) * 360) * Math.PI) / 180; // node i of depth d; slot 0 starts at 12 o'clock
const P = (r, a) => [C + r * Math.cos(a), C + r * Math.sin(a)];
const xy = (p) => p[0].toFixed(1) + " " + p[1].toFixed(1);

for (let d = 1; d <= D; d++) {
  let p = "";
  if (d === 1) p = `M${xy(P(R(1), A(1, 1)))}L${xy(P(R(1), A(1, 0)))}`; // the root's two children, through the middle
  else {
    const rm = (R(d - 1) + R(d)) / 2;
    for (let i = 0; i < 2 ** (d - 1); i++) {
      const a = A(d, 2 * i), b = A(d, 2 * i + 1);
      p += `M${xy(P(R(d - 1), A(d - 1, i)))}L${xy(P(rm, A(d - 1, i)))}M${xy(P(R(d), a))}L${xy(P(rm, a))}A${rm} ${rm} 0 0 1 ${xy(P(rm, b))}L${xy(P(R(d), b))}`;
    }
  }
  svg.append(el("path", { class: "br", d: p, "stroke-opacity": (1 - (d - 1) * 0.06).toFixed(2) }));
}
let stubs = "";
for (let i = 0; i < 2 ** D; i++) stubs += `M${xy(P(R(D), A(D, i)))}L${xy(P(RIM - 9, A(D, i)))}`;
svg.append(el("path", { class: "br", d: stubs, "stroke-opacity": ".5" }));
svg.append(el("circle", { class: "rim", cx: C, cy: C, r: RIM, pathLength: 1024, "stroke-dasharray": ".36 .64" })); // one tick per 1,024 secrets
svg.append(el("circle", { class: "rim2", cx: C, cy: C, r: RIM + 16 }));
const climbG = el("g");
svg.append(climbG, el("rect", { class: "rootbox", x: C - BOX / 2, y: C - BOX / 2, width: BOX, height: BOX, rx: 18 }));

// the root's square: the 256 bits of a roll, read like its hex, left to right and top down
const PITCH = 9.5, SQ = 7, X0 = C - (15 * PITCH + SQ) / 2;
const cell = (k) => `M${X0 + (k % 16) * PITCH} ${X0 + ((k / 16) | 0) * PITCH}h${SQ}v${SQ}h-${SQ}z`;
const bitsPath = (b, rows = 16) => { let d = ""; for (let k = 0; k < rows * 16; k++) if ((b[k >> 3] >> (7 - (k & 7))) & 1) d += cell(k); return d; };
const b0 = el("path", { class: "b0", d: Array.from({ length: 256 }, (_, k) => cell(k)).join("") }), b1 = el("path", { class: "b1", d: "" });
svg.append(b0, b1);

// ---------- one climb: from the slot's leaf on the rim to the root, siblings beside it ----------
// The route's points carry their height in the tree (0 = the leaf), so a failed check can turn red from the right place.
function route(slot, height) {
  const node = (d) => Math.floor(slot / 2 ** (height - d));
  const pts = [], push = (p, h) => pts.push([p[0], p[1], h]);
  push(P(RIM, A(D, node(D))), 0);
  push(P(R(D), A(D, node(D))), height - D);
  for (let d = D; d >= 1; d--) {
    const a = A(d, node(d)), h = height - d;
    if (d === 1) { push(P(BOX / 2 + 2, a), height); break; }
    const rm = (R(d - 1) + R(d)) / 2, b = A(d - 1, node(d - 1)), n = Math.max(1, Math.ceil(Math.abs(b - a) / (Math.PI / 90)));
    for (let k = 0; k <= n; k++) push(P(rm, a + ((b - a) * k) / n), h + 0.5);
    push(P(R(d - 1), b), h + 1);
  }
  return { pts, node };
}

let timers = [];
const later = (fn, ms) => timers.push(setTimeout(fn, ms));
const stopTimers = () => { timers.forEach((t) => { clearTimeout(t); clearInterval(t); }); timers = []; };

/** Draws a roll's climb and fills the root. Returns the ms until it has finished. */
function play(r, instant) {
  stopTimers();
  climbG.replaceChildren();
  const { pts, node } = route(r.slot, r.height);
  const len = [0];
  for (let k = 1; k < pts.length; k++) len.push(len[k - 1] + Math.hypot(pts[k][0] - pts[k - 1][0], pts[k][1] - pts[k - 1][1]));
  const total = len[len.length - 1], T = reduce || instant ? 0 : 1.5;
  const at = (h) => { const k = pts.findIndex((p) => p[2] >= h); return ((k < 0 ? total : len[k]) / total) * T; };
  const bad = r.flip ? r.flip.bad : null, cutH = bad == null ? r.height : Math.max(bad - 1, 0);

  // split the route where the hashes stop matching: lit before, red after
  let k = pts.findIndex((p) => p[2] >= cutH);
  if (k < 0) k = pts.length - 1;
  let cut = pts[k], cutLen = len[k];
  if (k > 0 && pts[k][2] > cutH) {
    const [x0, y0, h0] = pts[k - 1], [x1, y1, h1] = pts[k], f = (cutH - h0) / (h1 - h0);
    cut = [x0 + (x1 - x0) * f, y0 + (y1 - y0) * f, cutH];
    cutLen = len[k - 1] + (len[k] - len[k - 1]) * f;
  }
  const line = (ps, cls, from, to) => {
    if (ps.length < 2) return;
    const e = el("path", { class: "path " + cls, pathLength: 1, d: "M" + ps.map(xy).join("L") }, { "--climb": (((to - from) / total) * T).toFixed(3) + "s" });
    e.style.animationDelay = ((from / total) * T).toFixed(3) + "s";
    climbG.append(e);
  };
  line([...pts.slice(0, k).filter((p) => p[2] < cutH), cut], "ok", 0, cutLen);
  if (bad != null) line([cut, ...pts.slice(k).filter((p) => p[2] > cutH)], "no", cutLen, total);

  const mark = (p, cls, s, h) => climbG.append(el("rect", { class: cls, x: (p[0] - s / 2).toFixed(1), y: (p[1] - s / 2).toFixed(1), width: s, height: s, rx: 2.5 }, { "--at": at(h).toFixed(3) + "s" }));
  for (let d = D; d >= 1; d--) {
    const h = r.height - d, wrong = bad != null && h >= bad;
    mark(P(R(d), A(d, node(d) ^ 1)), "sib" + (r.flip && r.flip.sib === h ? " bad" : ""), 13, h);
    mark(P(R(d), A(d, node(d))), "node" + (wrong ? " bad" : ""), 11, h);
  }
  mark(pts[0], "tip" + (bad === 0 ? " node bad" : ""), 13, 0);

  seal.classList.remove("climb", "lit", "fail");
  b1.setAttribute("d", "");
  void seal.getBoundingClientRect(); // restart the animations
  seal.classList.add("climb");
  tag(r, A(D, node(D)));

  const ms = T * 1000;
  const finish = () => {
    seal.classList.add(bad == null ? "lit" : "fail");
    if (bad != null) return;
    if (reduce || instant) return b1.setAttribute("d", bitsPath(r.bits));
    for (let row = 1; row <= 16; row++) later(() => b1.setAttribute("d", bitsPath(r.bits, row)), row * 26); // written in, row by row
  };
  ms ? later(finish, ms + 40) : finish();
  return ms + 500;
}

// the slot's name, just outside the rim
const leafTag = $("leafTag");
function tag(r, a) {
  $("leafNum").textContent = r.slot.toLocaleString("en-US");
  leafTag.firstChild.textContent = r.sim ? "demo slot " : "key slot ";
  leafTag.hidden = false;
  const [x, y] = P(RIM + 40, a), hw = leafTag.offsetWidth / 2, hh = leafTag.offsetHeight / 2;
  leafTag.style.left = `clamp(${hw}px, ${(x / 10).toFixed(2)}%, calc(100% - ${hw}px))`;
  leafTag.style.top = `clamp(${hh}px, ${(y / 10).toFixed(2)}%, calc(100% - ${hh}px))`;
}

// ---------- the receipt under the seal ----------
const rRoll = $("rRoll"), rSteps = $("rSteps"), rHex = $("rHex");
const view = (steps) => { rRoll.classList.toggle("off", steps); rSteps.classList.toggle("off", !steps); };
const lines = (h) => { const g = h.match(/.{8}/g); return `<span>${g.slice(0, 4).join(" ")}</span><span>${g.slice(4).join(" ")}</span>`; };
const ext = (href, text) => `<a class="lnk ext" href="${api.esc(href)}" target="_blank" rel="noopener">${text}</a>`;
const sep = `<span class="sep" aria-hidden="true">·</span>`;

// The receipt keeps the tallest height it has had at this width, so the hero never jumps between states.
const box = $("receipt");
let tallest = 0, width = innerWidth;
function hold() { box.style.minHeight = ""; tallest = Math.max(tallest, box.offsetHeight); box.style.minHeight = tallest + "px"; }
addEventListener("resize", () => { if (innerWidth !== width) { width = innerWidth; tallest = 0; hold(); } }); // phones resize on scroll

let cur = null; // the roll on show
function receipt(r) {
  cur = r;
  view(false);
  rHex.className = "r-hex";
  if (r.flip) {
    $("rWhat").textContent = "One bit flipped";
    $("rMeta").textContent = r.flip.where;
    rHex.className = "r-hex no";
    rHex.textContent = `Misses the root. Solana rejects this proof with InvalidProof and writes nothing.`;
  } else {
    $("rWhat").textContent = r.label;
    $("rMeta").textContent = r.meta.filter(Boolean).join(" · ");
    rHex.innerHTML = lines(hex(r.bits));
  }
  const acts = [];
  if (!r.sim) {
    acts.push(ext(api.explorer("address", r.request), "Request"));
    if (r.answerSig) acts.push(sep, ext(api.explorer("tx", r.answerSig), "Answer"));
    acts.push(sep, `<a class="lnk" href="/verify?r=${encodeURIComponent(r.request)}">Verify</a>`);
  }
  if (r.proof) acts.push(`<button class="tbtn" type="button" id="flipBtn">${r.flip ? "Undo the flip" : "Flip a bit"}</button>`);
  if (r.sim) acts.push(`<button class="tbtn" type="button" id="againBtn">Try live again</button>`);
  $("rActs").innerHTML = acts.join("");
  $("flipBtn")?.addEventListener("click", flip);
  $("againBtn")?.addEventListener("click", start);
  hold();
  uses(r);
}

// the four steps of a live roll
const STEP = [null, ["Sending your request", "Request sent"], ["Landing in a Solana slot", "Landed in a Solana slot"], ["Waiting for the oracle", "The oracle answered"], ["Checking the proof in your browser", "Proof checked in your browser"]];
function step(n, state, v = "") {
  const li = $("s" + n);
  li.className = state;
  li.querySelector(".t").textContent = STEP[n][state === "done" ? 1 : 0];
  li.querySelector(".v").innerHTML = v;
}

/**
 * Checks a fulfilled request's proof in this browser: with the API's copy of its inputs when it has one
 * (a demo roll's account is closed after 5 minutes), else read from devnet. Null if neither answers.
 */
async function check(addr, q) {
  let salt, root, slotHash, proof, slot = q.vrfSlot, want = q.randomness;
  if (q.salt && q.root && q.slotHash && q.proof) [salt, root, slotHash, proof] = [q.salt, q.root, q.slotHash, q.proof].map(unhex);
  else {
    const acct = await readRequest(addr), got = acct && (await fetchProof(addr, q.fulfillSignature));
    if (!acct || !got) return null;
    ({ salt, root, slotHash, slot } = acct);
    proof = got.proof;
    want = hex(acct.randomness);
  }
  const msg = requestMessage(b58decode(addr), slotHash), v = verify(salt, root, slot, proof, msg);
  return { ok: v.ok && hex(v.output) === want, slot, proof, salt, root, msg, bits: v.output };
}

// ---------- the rolls on show before anyone presses the button ----------
let rolls = [], idx = 0, loopT = 0, seen = false, busy = false;
const fromApi = (q, i) => ({
  request: q.request, slot: q.vrfSlot, height: 20, bits: unhex(q.randomness), answerSig: q.fulfillSignature,
  label: (i === 0 ? "Latest" : "Earlier") + " roll on devnet",
  meta: [`key slot ${q.vrfSlot.toLocaleString("en-US")}`, q.answerMs != null && `answered in ${api.dur(q.answerMs)}`, q.at && api.ago(q.at)],
});
async function bundled() { // the roll in roll.json, read from devnet when the site was built, and checked here
  const j = await fetch("/roll.json").then((r) => r.json());
  const msg = requestMessage(b58decode(j.request), unhex(j.slotHash)), proof = unhex(j.proof);
  const v = verify(unhex(j.salt), unhex(j.root), j.vrfSlot, proof, msg);
  if (!v.ok || hex(v.output) !== j.randomness) return null;
  return {
    request: j.request, slot: j.vrfSlot, height: 20, bits: v.output, answerSig: j.fulfillSignature, proof, salt: unhex(j.salt), root: unhex(j.root), msg,
    label: "Devnet roll, checked in your browser",
    meta: [`key slot ${j.vrfSlot}`, `answered in ${api.dur((j.fulfillSlot - j.requestedSlot) * 400)}`, new Date(j.fulfillTime * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })], // slots at 400 ms, as the API counts
  };
}
async function cycle() {
  clearTimeout(loopT);
  if (busy || !rolls.length) return;
  const my = token, r = rolls[idx++ % rolls.length];
  if (!r.proof && !r.tried) { // fetch its proof once and check it here, which also lets you flip a bit of it
    r.tried = true;
    try {
      const c = await check(r.request, await api.request(r.request));
      if (c?.ok) Object.assign(r, c, { label: r.label.replace(" on devnet", "") + ", checked in your browser" });
    } catch { /* shown unchecked, with Verify beside it */ }
    if (busy || my !== token) return;
  }
  receipt(r);
  const ms = play(r, !seen);
  if (!reduce && seen && !document.hidden) loopT = setTimeout(cycle, ms + 7500);
}
(async () => {
  try { rolls = (await api.requests(20)).filter((q) => q.status === "fulfilled" && q.randomness && q.vrfSlot != null).slice(0, 5).map(fromApi); } catch { /* no API: the bundled roll */ }
  if (!rolls.length) { const b = await bundled().catch(() => null); if (b) rolls = [b]; }
  if (!busy) cycle();
})();
new IntersectionObserver(([e]) => {
  const was = seen;
  seen = e.isIntersecting;
  if (seen && !was && !busy && rolls.length) { idx = Math.max(0, idx - 1); cycle(); } // replay what's on show, now that it can be seen
  if (!seen) clearTimeout(loopT);
}, { threshold: 0.35 }).observe(seal);
document.addEventListener("visibilitychange", () => { if (!document.hidden && seen && !busy) { idx = Math.max(0, idx - 1); cycle(); } });

// ---------- a live roll ----------
let token = 0;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function start() {
  if (tryBtn.disabled) return;
  const my = ++token;
  busy = true;
  clearTimeout(loopT);
  tryBtn.disabled = true;
  tryBtn.textContent = "Rolling…";
  [1, 2, 3, 4].forEach((n) => step(n, ""));
  view(true);
  step(1, "now");
  say("Sending a request to Solana devnet.");
  let sent;
  try { sent = await api.roll(); } catch (e) { return my === token && simulate(why(e)); }
  if (my !== token) return;
  if (!sent?.request) return simulate("The live API answered without a request, so this roll ran on a demo key in your browser.");
  const addr = sent.request;
  step(1, "done", ext(api.explorer(sent.signature ? "tx" : "address", sent.signature || addr), api.short(addr)));
  step(2, "now");

  const t0 = Date.now();
  let q = null, misses = 0, waitT = 0;
  while (Date.now() - t0 < 90000) {
    await sleep(1000);
    if (my !== token) return;
    try { q = await api.request(addr); misses = 0; } catch (e) { q = null; if (e.status !== 404 && e.status !== 429 && ++misses >= 6) break; continue; } // 404: not seen yet; 429: polled too fast
    if (q.requestedSlot != null && !waitT) {
      step(2, "done", "slot " + q.requestedSlot.toLocaleString("en-US"));
      step(3, "now");
      const w0 = Date.now(), v = $("s3").querySelector(".v");
      waitT = setInterval(() => (v.textContent = api.dur(Date.now() - w0)), 100);
      say("The request landed. Waiting for the oracle.");
    }
    if (q.status !== "pending") break;
  }
  clearInterval(waitT);
  if (my !== token) return;
  if (q?.status === "cancelled") return stuck(addr, "This request was cancelled after its timeout, so the fee went back to the payer with the oracle's penalty.");
  if (q?.status !== "fulfilled" || !q.randomness) return stuck(addr, misses >= 6 ? "The API stopped answering while we waited." : "No answer after 90 seconds. If the oracle never answers, the request can be cancelled after its timeout for a refund plus a penalty.");

  step(3, "done", q.answerMs != null ? "in " + api.dur(q.answerMs) : "");
  step(4, "now");
  say(`The oracle answered${q.answerMs != null ? " in " + api.dur(q.answerMs).replace("\u00a0", " ") : ""}. Checking the proof.`);
  const r = {
    request: addr, slot: q.vrfSlot, height: 20, bits: unhex(q.randomness), answerSig: q.fulfillSignature, mine: true,
    label: "Your roll", meta: [`key slot ${(q.vrfSlot ?? 0).toLocaleString("en-US")}`, q.answerMs != null && `answered in ${api.dur(q.answerMs)}`],
  };
  try {
    const c = await check(addr, q);
    if (my !== token) return;
    if (!c) throw new Error("no proof");
    if (!c.ok) {
      step(4, "bad", "doesn't match");
      say("The proof didn't check out in this browser.");
    } else {
      Object.assign(r, c, { label: "Your roll, checked in your browser" });
      step(4, "done", "21 hashes");
      say("Proof checked: the climb lands on the committed root.");
    }
  } catch {
    if (my !== token) return;
    step(4, "skip", `<a href="/verify?r=${encodeURIComponent(addr)}">check it on Verify</a>`);
    say("The proof couldn't be fetched just now. The roll is done; check it on the verify page.");
  }
  later(() => finish(r, my), 900);
}
function finish(r, my) {
  if (my !== token) return;
  receipt(r);
  play(r);
  tryBtn.disabled = false;
  tryBtn.textContent = "Roll again";
}
function stuck(addr, text) {
  view(false);
  $("rWhat").textContent = "Your request";
  $("rMeta").textContent = api.short(addr);
  rHex.className = "r-hex no";
  rHex.textContent = text;
  $("rActs").innerHTML = ext(api.explorer("address", addr), "Request") + sep + `<a class="lnk" href="/explorer">Explorer</a>`;
  tryBtn.disabled = false;
  tryBtn.textContent = "Try again";
  say(text);
}
function why(e) {
  const said = e.message ? e.message.replace(/([^.!?])$/, "$1.") + " " : "";
  const wait = e.retry ? `Try again in ${e.retry}\u00a0s. ` : "";
  if (e.status === 429) return (said || "Live rolls are rate-limited right now. ") + (said.includes("again") ? "" : wait) + "This one ran on a demo key in your browser.";
  if (e.status) return (said || "Live rolls are paused right now. ") + "This one ran on a demo key in your browser.";
  return "The live API didn't answer, so this one ran on a demo key in your browser.";
}

// ---------- the same check, on a demo key of 1,024 slots made in this browser ----------
let demo = null;
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
function simulate(text) {
  ++token;
  if (!demo) demo = keygen(rand(32), 10);
  const slot = (Math.random() * 1024) | 0, msg = requestMessage(rand(32), rand(32)), proof = prove(demo, slot); // a made-up request and slot hash
  const v = verify(demo.salt, demo.root, slot, proof, msg, 10);
  const r = { sim: true, slot, height: 10, bits: v.output, proof, salt: demo.salt, root: demo.root, msg, label: "Simulated in your browser", meta: [text] };
  receipt(r);
  play(r);
  tryBtn.disabled = false;
  tryBtn.textContent = "Roll again";
  say(text);
}

// ---------- flip one bit of the proof: the climb misses the root ----------
function flip() {
  const r = cur;
  if (!r?.proof) return;
  ++token;
  busy = true;
  clearTimeout(loopT);
  if (r.flip) { r.proof[r.flip.byte] ^= 1 << r.flip.bit; r.flip = null; receipt(r); play(r); return say("Flip undone. The proof checks again."); }
  const byte = (Math.random() * r.proof.length) | 0, bit = (Math.random() * 8) | 0;
  const honest = verify(r.salt, r.root, r.slot, r.proof, r.msg, r.height);
  r.proof[byte] ^= 1 << bit;
  const bent = verify(r.salt, r.root, r.slot, r.proof, r.msg, r.height);
  const bad = honest.nodes.findIndex((n, l) => hex(n) !== hex(bent.nodes[l])), level = byte < 16 ? -1 : (byte - 16) >> 5;
  r.flip = { byte, bit, bad, sib: level, where: `Bit ${bit} of byte ${byte}, in ${level < 0 ? "the slot's secret" : `sibling hash ${level + 1} of ${r.height}`}.` };
  receipt(r);
  play(r);
  say("One bit flipped. The climb misses the root, so the program would reject the proof.");
}

// ---------- buttons: the hero's own, and the header's, which hides while the hero's is on screen ----------
const top = $("topTry");
function go(e) {
  e?.preventDefault();
  const s = $("stage").getBoundingClientRect();
  if (s.top < 0 || s.bottom > innerHeight) $("stage").scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: innerHeight > s.height + 120 ? "center" : "start" });
  start();
}
tryBtn.addEventListener("click", go);
top.addEventListener("click", go);
new IntersectionObserver(([e]) => top.classList.toggle("away", e.isIntersecting)).observe(tryBtn);
if (location.hash === "#roll") { history.replaceState(null, "", location.pathname); go(); } // "Try a live roll" from another page

// the seal leans towards the pointer
if (!reduce && matchMedia("(hover: hover)").matches) {
  const hero = document.querySelector(".hero");
  hero.addEventListener("pointermove", (e) => { const b = hero.getBoundingClientRect(); seal.style.setProperty("--px", (((e.clientX - b.left) / b.width) * 2 - 1).toFixed(3)); seal.style.setProperty("--py", (((e.clientY - b.top) / b.height) * 2 - 1).toFixed(3)); });
  hero.addEventListener("pointerleave", () => { seal.style.setProperty("--px", 0); seal.style.setProperty("--py", 0); });
}

// ---------- live numbers: a number we don't know, or a zero, stays hidden ----------
api.stats().then((s) => {
  const box = $("stats");
  const set = (k, html) => { const d = box.querySelector(`[data-k="${k}"]`); d.querySelector("dd").innerHTML = html; d.hidden = false; box.hidden = false; };
  if (s.answered > 0) set("answered", api.count(s.answered));
  if (s.medianMs > 0) set("median", api.dur(s.medianMs));
  if (s.stake > 0n) set("stake", api.sol(s.stake, 2));
  if (s.online != null) set("node", `<i class="sq ${s.online ? "on" : "off"}"></i>${s.online ? "Online" : "Offline"}`);
  if (s.fee != null) $("ourFee").textContent = api.sol(s.fee) + " on devnet";
}).catch(() => {});

// ---------- the use cases, drawn from the roll on show ----------
const tix = Array.from({ length: 48 }, () => document.createElement("i"));
$("vTix").append(...tix);
const balls = Array.from({ length: 6 }, () => document.createElement("b"));
$("vBalls").append(...balls);
const u64le = (b) => b.slice(0, 8).reduceRight((n, x) => (n << 8n) | BigInt(x), 0n);
function uses(r) {
  if (r.flip) return;
  const b = r.bits;
  $("usesFrom").textContent = r.sim ? "the simulated roll at the top of the page" : `devnet roll ${api.short(r.request)}`;
  $("vCoinT").textContent = b[0] & 1 ? "Heads" : "Tails";
  const win = Number(u64le(b) % 48n);
  tix.forEach((t, i) => t.classList.toggle("win", i === win));
  $("tixLine").textContent = `Of 48 entries, numbered from 0, this roll picks ${win}.`;
  const pool = Array.from({ length: 49 }, (_, i) => i + 1), picks = [];
  for (let i = 0; i < 6; i++) picks.push(pool.splice(Number(BigInt("0x" + hex(sha256(b, Uint8Array.of(i)))) % BigInt(pool.length)), 1)[0]);
  picks.sort((x, y) => x - y).forEach((n, i) => (balls[i].textContent = n));
  $("ballLine").textContent = `This roll draws ${picks.join(", ")}.`;
}
