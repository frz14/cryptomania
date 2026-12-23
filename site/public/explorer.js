// The explorer: the oracle's numbers and its recent requests, from the site's API, refreshed every 10 s.
// A row opens /verify for that request. Markup in explorer.html.
import * as api from "./api.js";

const $ = (id) => document.getElementById(id);
const body = $("rqBody"), msg = $("rqMsg");
const COPY = `<svg class="n" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg><svg class="y" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>`;
const copy = (text, label) => `<button class="cp" type="button" data-copy="" data-text="${api.esc(text)}" aria-label="${api.esc(label)}">${COPY}</button>`;
const CHIP = { fulfilled: ["ok", "Answered"], pending: ["", "Waiting"], cancelled: ["no", "Cancelled"] };

// ---------- the oracle card ----------
function oracle(s) {
  const st = $("orState");
  if (s.online != null) {
    st.innerHTML = `<i class="sq ${s.online ? "on" : "off"}"></i>${s.online ? "Online" : "Offline"}${s.tick ? `<span class="sr">, last checked ${api.ago(s.tick)}</span>` : ""}`;
    st.title = s.tick ? "Node last checked in " + api.ago(s.tick).replace(/\u00a0/g, " ") : "";
    st.hidden = false;
  }
  if (s.oracle) {
    $("orWho").innerHTML = `<a href="${api.explorer("address", s.oracle)}" target="_blank" rel="noopener" class="ext" aria-label="Oracle ${api.esc(s.oracle)} on Solana Explorer">${api.esc(api.short(s.oracle, 6, 6))}</a>${copy(s.oracle, "Copy the oracle address")}`;
    $("orWho").hidden = false;
  }
  const rows = [];
  const row = (k, v, small) => v != null && rows.push(`<div><dt>${k}</dt><dd>${v}${small ? `<small>${small}</small>` : ""}</dd></div>`);
  row("Stake", s.stake > 0n ? api.sol(s.stake, 4) : null);
  row("Fee per request", s.fee != null ? api.sol(s.fee) : null);
  row("Penalty if it misses", s.penalty > 0n ? api.sol(s.penalty) : null);
  row("Timeout", s.timeout ? `${api.count(s.timeout)} slots` : null, s.timeout ? `about ${api.dur(s.timeout * 400)}` : null);
  if (s.used != null) {
    const pct = (s.used / s.total) * 100;
    rows.push(`<div><dt>Key slots used</dt><dd>${api.count(s.used)} <small>of ${api.count(s.total)}</small><div class="meter" role="img" aria-label="${pct < 0.01 ? "under 0.01" : pct.toFixed(2)}% of the key used"><i></i></div></dd></div>`);
  }
  row("Answered", s.answered > 0 ? api.count(s.answered) : null, s.answered24h > 0 ? `${api.count(s.answered24h)} in the last 24 h` : null);
  row("Median answer", s.medianMs > 0 ? api.dur(s.medianMs) : null);
  if (s.keyRoot) rows.push(`<div class="span"><dt>Key root</dt><dd class="addr"><code>${api.esc(s.keyRoot.slice(0, 8) + "\u2026" + s.keyRoot.slice(-6))}</code>${copy(s.keyRoot, "Copy the key root")}</dd></div>`);
  $("orFacts").innerHTML = rows.join("");
  const bar = $("orFacts").querySelector(".meter i");
  if (bar) bar.style.width = Math.max(0.5, (s.used / s.total) * 100) + "%"; // CSSOM: the CSP allows no inline styles
}

// ---------- the requests ----------
let seen = null; // addresses already shown, so new ones can arrive lit
function rowHtml(q, fresh) {
  const [cls, label] = CHIP[q.status] || ["", q.status];
  const verify = `/verify?r=${encodeURIComponent(q.request)}`;
  const when = q.at ? api.ago(q.at) : q.requestedSlot != null ? `slot ${api.count(q.requestedSlot)}` : "";
  return `<tr${fresh ? ' class="new"' : ""} data-href="${verify}">
    <td><div class="req"><a href="${verify}" aria-label="Check request ${api.esc(q.request)}">${api.esc(api.short(q.request, 5, 5))}</a>${copy(q.request, "Copy the request address")}${q.demo ? '<span class="demo">demo</span>' : ""}</div></td>
    <td class="t-st"><span class="chip ${cls}">${label}</span></td>
    <td class="t-ms">${q.status === "fulfilled" && q.answerMs != null ? api.dur(q.answerMs) : ""}</td>
    <td class="t-rnd"><span class="rnd">${q.randomness ? q.randomness.slice(0, 10) + "\u2026" + q.randomness.slice(-6) : ""}</span></td>
    <td class="t-ago"><span class="ago">${when}</span></td>
  </tr>`;
}
function list(rows) {
  msg.hidden = true;
  if (!rows.length) {
    body.innerHTML = "";
    msg.className = "rq-msg";
    msg.innerHTML = `No requests yet. <a class="lnk" href="/#roll">Try a live roll</a> and it shows up here.`;
    msg.hidden = false;
    return;
  }
  const fresh = (q) => seen && !seen.has(q.request);
  body.innerHTML = rows.map((q) => rowHtml(q, fresh(q))).join("");
  seen = new Set(rows.map((q) => q.request));
}
// the whole row opens the check; the link, the copy button and text selection keep their own behaviour
body.addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-href]");
  if (!tr || e.target.closest("a, button") || getSelection().toString()) return;
  location.href = tr.dataset.href;
});

let failed = 0, timer = 0;
async function load() {
  clearTimeout(timer);
  const [s, r] = await Promise.allSettled([api.stats(), api.requests(50)]);
  if (s.status === "fulfilled") oracle(s.value);
  if (r.status === "fulfilled") {
    failed = 0;
    list(r.value);
    $("rqWhen").textContent = "Updated " + new Date().toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" }) + ", every 10\u00a0s";
  } else if (++failed === 1 || !seen) {
    if (!seen) body.innerHTML = "";
    msg.className = "rq-msg no";
    msg.innerHTML = `${api.esc(r.reason.message || "Couldn't reach the API.")} <button class="tbtn" type="button" id="retry">Try again</button>`;
    msg.hidden = false;
    $("retry").addEventListener("click", load);
  }
  if (!document.hidden) timer = setTimeout(load, failed ? 30000 : 10000);
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) load(); else clearTimeout(timer); });
load();
