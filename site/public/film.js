// The film: one real devnet roll (roll.json, read from the chain when the site was built and checked here
// again), played in the sticky panel as the steps beside it scroll past. Markup in index.html, look in land.css.
import { verify, requestMessage, unhex, hex, b58decode } from "./vrf.js";

const $ = (id) => document.getElementById(id);
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
const NS = "http://www.w3.org/2000/svg";
const film = $("film"), stage = $("fstage"), wrap = stage.parentElement;
const steps = [...document.querySelectorAll(".steps .step")], prog = [...film.querySelectorAll(".prog i")];
const sc = [$("scCommit"), $("scReq"), $("scProve"), $("scCheck"), $("scUse")];
const fmt = (n) => Math.round(n).toLocaleString("en-US");
const short = (h, a, b) => h.slice(0, a) + "\u2026" + h.slice(-b);
const svgEl = (tag, attrs, at) => { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); if (at != null) e.style.setProperty("--at", at.toFixed(2) + "s"); return e; };

let j, nodes;
try {
  j = await fetch("/roll.json").then((r) => r.json());
  const v = verify(unhex(j.salt), unhex(j.root), j.vrfSlot, unhex(j.proof), requestMessage(b58decode(j.request), unhex(j.slotHash)));
  if (!v.ok || hex(v.output) !== j.randomness) throw new Error("roll.json doesn't check out");
  nodes = v.nodes.map(hex);
} catch {
  wrap.hidden = true; // the steps still read on their own
}

if (nodes) {
  // the numbers, all from the roll
  $("fReq").textContent = "request " + short(j.request, 4, 4);
  $("fSalt").textContent = j.salt;
  $("fRoot").textContent = short(j.root, 24, 8);
  $("fReq2").textContent = j.request;
  $("fVrf").textContent = fmt(j.vrfSlot);
  $("fLanded").textContent = fmt(j.requestedSlot);
  $("fSlotHash").textContent = short(j.slotHash, 28, 8);
  $("fSecret").textContent = j.proof.slice(0, 32);
  const g = j.randomness.match(/.{8}/g);
  $("fRnd").innerHTML = `<span>${g.slice(0, 4).join(" ")}</span><span>${g.slice(4).join(" ")}</span>`;
  const bit = parseInt(j.randomness.slice(0, 2), 16) & 1;
  $("coinFace").textContent = bit ? "H" : "T";
  $("coinText").textContent = `Bit 0 is ${bit}, so a coin flip that calls 1 heads lands ${bit ? "heads" : "tails"}.`;
  $("atReq").textContent = "Slot " + fmt(j.requestedSlot);
  $("atProve").textContent = `Slot ${fmt(j.fulfillSlot)}, ${fmt(j.fulfillSlot - j.requestedSlot)} slots later`;

  // 1. sixteen leaves pair up into one root
  const mini = $("mini"), LX = (l, i) => 12.5 + 25 * (i * 2 ** l + (2 ** l - 1) / 2), LY = (l) => 204 - l * 44, SZ = (l) => (l === 4 ? 16 : l ? 11 : 9);
  const when = (l) => (l === 0 ? 0 : 0.75 + (l - 1) * 0.3);
  for (let l = 1; l <= 4; l++)
    for (let i = 0; i < 16 >> l; i++)
      for (const c of [2 * i, 2 * i + 1]) {
        const cx = LX(l - 1, c), cy = LY(l - 1) - SZ(l - 1) / 2, px = LX(l, i), my = (LY(l - 1) + LY(l)) / 2;
        mini.append(svgEl("path", { class: "e", pathLength: 1, d: `M${cx} ${cy}V${my}H${px}V${LY(l) + SZ(l) / 2}` }, when(l) - 0.2));
      }
  for (let l = 0; l <= 4; l++)
    for (let i = 0; i < 16 >> l; i++) {
      const s = SZ(l);
      mini.append(svgEl("rect", { class: "n" + (l === 0 ? " lf" : l === 4 ? " rt" : ""), x: LX(l, i) - s / 2, y: LY(l) - s / 2, width: s, height: s, rx: 2.5 }, l ? when(l) : i * 0.045));
    }

  // 2. the belt of Solana slots, the request landing in its own
  const belt = $("belt"), HIT = 6;
  for (let k = 0; k < 11; k++) {
    const s = document.createElement("span");
    s.innerHTML = `${fmt(j.requestedSlot - HIT + k)}<small>slot</small>`;
    belt.append(s);
  }
  const hit = belt.children[HIT], centre = (k) => 220 - (k * 104 + 48);
  belt.style.setProperty("--from", centre(2) + "px");
  belt.style.setProperty("--to", centre(HIT) + "px");

  // 3. the proof: the secret, then 20 sibling hashes, to scale
  const cells = Array.from({ length: 21 }, () => document.createElement("i"));
  $("pbar").append(...cells);

  // 4. the climb: 21 hashes, leaf at the bottom
  const rows = nodes.map((n, l) => {
    const li = document.createElement("li");
    li.innerHTML = `<span>${l === 0 ? "leaf" : l === 20 ? "root" : l}</span><span>${short(n, 12, 8)}</span>`;
    if (l === 20) li.className = "peak";
    $("climb").append(li);
    return li;
  });

  let cur = -1, timers = [];
  const later = (fn, ms) => timers.push(setTimeout(fn, reduce ? 0 : ms));
  const clear = () => { timers.forEach(clearTimeout); timers = []; };
  const restart = (el, ...on) => { el.classList.remove("go", "done", "landed", "hashed"); void el.offsetWidth; el.classList.add(...on); };

  function commit() {
    restart(sc[0], "go");
    later(() => sc[0].classList.add("done"), 2000);
    if (!reduce) later(commit, 7600);
  }
  function request() {
    hit.classList.remove("hit");
    restart(sc[1], "go");
    later(() => { hit.classList.add("hit"); sc[1].classList.add("landed"); }, 1450);
    later(() => sc[1].classList.add("hashed"), 2700);
    if (!reduce) later(request, 8200);
  }
  function proof() {
    cells.forEach((c) => c.classList.remove("on"));
    $("fBytes").textContent = "0";
    cells.forEach((c, k) => later(() => { c.classList.add("on"); $("fBytes").textContent = fmt(16 + 32 * k); }, 300 + k * 75));
    if (!reduce) later(proof, 300 + 21 * 75 + 5200);
  }
  function check() {
    rows.forEach((r) => r.classList.remove("on"));
    sc[3].classList.remove("done");
    $("fHashes").textContent = "0";
    rows.forEach((r, k) => later(() => { r.classList.add("on"); $("fHashes").textContent = k + 1; }, 300 + k * 80));
    later(() => sc[3].classList.add("done"), 300 + 21 * 80 + 120);
    if (!reduce) later(check, 300 + 21 * 80 + 5400);
  }
  function use() {
    restart(sc[4], "go");
    if (!reduce) later(use, 8000);
  }
  const SCENES = [commit, request, proof, check, use];
  function setStep(i) {
    if (i === cur) return;
    cur = i;
    clear();
    steps.forEach((s, n) => s.classList.toggle("on", n === i));
    prog.forEach((p, n) => p.classList.toggle("on", n <= i));
    sc.forEach((s, n) => s.classList.toggle("on", n === i));
    SCENES[i]();
  }

  // the film is drawn at 440×400; it shrinks a little on tablets, and on a phone to fit above the text
  const vw = () => document.documentElement.clientWidth, phone = () => vw() < 860;
  function fit() {
    const k = phone() ? Math.min((vw() - 32) / 440, (innerHeight * 0.42) / 400, 1) : vw() <= 1080 ? 400 / 440 : 1;
    stage.style.width = 440 * k + "px";
    stage.style.height = 400 * k + "px";
    stage.style.borderRadius = 22 * k + "px";
    film.style.transform = k === 1 ? "" : `scale(${k})`;
  }
  function track() {
    const line = phone() ? wrap.getBoundingClientRect().bottom + Math.min(140, innerHeight * 0.2) : innerHeight * 0.55;
    let a = 0;
    steps.forEach((s, i) => { if (s.getBoundingClientRect().top <= line) a = i; });
    setStep(a);
  }
  let queued = false;
  const onScroll = () => { if (queued) return; queued = true; requestAnimationFrame(() => { queued = false; track(); }); };
  addEventListener("scroll", onScroll, { passive: true });
  addEventListener("resize", () => { fit(); onScroll(); });
  fit();
  track();
}
