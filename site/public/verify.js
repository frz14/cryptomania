// The verify page: read a request from devnet, take the proof out of its Fulfill transaction and re-run it here.
// A request account closed after use falls back to the copy the site's node kept, and says so.
import { verify, requestMessage, b58decode, hex, unhex, equal, HEIGHT } from "./vrf.js";
import { readRequest, fetchProof, getTx, findProof } from "./chain.js";
import * as api from "./api.js";

const $ = (id) => document.getElementById(id);
const form = $("form"), input = $("addr"), go = $("go"), msg = $("msg"), result = $("result");
const wide = () => innerWidth > 640; // phones get shorter hashes so each fits its column
const short = (b) => wide() ? hex(b.subarray(0, 6)) + "\u2026" + hex(b.subarray(b.length - 4)) : hex(b.subarray(0, 4)) + "\u2026" + hex(b.subarray(b.length - 3));
const n = (x) => Number(x).toLocaleString("en-US");
const link = (kind, id) => `<a class="lnk ext" href="${api.explorer(kind, id)}" target="_blank" rel="noopener">${api.esc(api.short(id))}</a>`;

function say(text, bad = false) {
  msg.className = "vmsg" + (bad ? " no" : "");
  msg.innerHTML = text;
}

// Draws the verdict, the facts and the climb, root first.
function show({ ok, title, text, facts, proof, nodes }) {
  result.hidden = false;
  $("recent").hidden = true;
  $("verdict").className = "verdict " + (ok ? "ok" : "no");
  $("vTitle").textContent = title;
  $("vText").innerHTML = text;
  $("facts").innerHTML = facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("");
  const ladder = $("ladder");
  ladder.className = "ladder" + (ok ? "" : " no");
  $("ladderH").textContent = `The climb, root first: ${nodes.length} hashes from the leaf up.`;
  const rows = [];
  for (let l = nodes.length - 1; l >= 1; l--) { // row l: the sibling that went in, the hash that came out
    const sib = proof.subarray(16 + 32 * (l - 1), 48 + 32 * (l - 1)), top = l === nodes.length - 1;
    rows.push(`<li${top ? ' class="root"' : ""}><span class="lv">${top ? "Root" : l}</span><code title="${hex(sib)}">${short(sib)}</code><code class="nd" title="${hex(nodes[l])}">${short(nodes[l])}</code></li>`);
  }
  rows.push(`<li><span class="lv">Leaf</span><code title="${hex(proof.subarray(0, 16))}">${wide() ? "secret " : ""}${short(proof.subarray(0, 16))}</code><code class="nd" title="${hex(nodes[0])}">${short(nodes[0])}</code></li>`);
  ladder.innerHTML = rows.join("");
  result.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "nearest" });
}

const verdict = (match, r) => ({
  ok: match,
  title: match ? "The roll checks out" : "The roll does not check out",
  lead: match
    ? `Your browser re-ran the proof: ${r.nodes.length} hashes land on the key's root, and one more, over the request and its slot hash, gives exactly the randomness that was written on chain.`
    : r.ok ? "The proof reaches the root, but the output it gives is not the randomness that was written on chain." : "The proof's climb does not land on the key's root.",
});

async function check(address) {
  let request;
  try { request = b58decode(address); } catch { request = null; }
  if (!request || request.length !== 32) {
    input.setAttribute("aria-invalid", "true");
    return say("That isn't a Solana address. It should be 32 to 44 letters and digits, like the request address your transaction created.", true);
  }
  input.removeAttribute("aria-invalid");
  say("Reading the request from devnet…");
  const [acct, row] = await Promise.allSettled([readRequest(address), api.request(address)]);
  const q = row.status === "fulfilled" ? row.value : null;
  if (acct.status === "rejected" && acct.reason.notRequest) return say("That account exists, but it isn't a Cryptomania request.", true);
  if (acct.status === "fulfilled" && acct.value) return fromChain(address, request, acct.value, q);
  if (q) return fromNode(address, request, q, acct.status === "rejected" ? acct.reason : null);
  if (acct.status === "rejected") throw acct.reason; // devnet didn't answer, and the node has no copy
  say("Nothing lives at that address on devnet, and the site's node has no record of it. A request closed after use leaves the chain with its key and slot, so there's nothing to check it against.");
}

// The request account is still on chain: everything comes from devnet.
async function fromChain(address, request, a, q) {
  if (a.status === 0) return say(`This request is still waiting for its oracle. It has key slot ${n(a.slot)}, and it can be cancelled for a refund after Solana slot ${n(a.deadline)}.`);
  if (a.status === 2) return say("This request was cancelled: the oracle missed its deadline, so the fee went back with the penalty. There is no roll to check.");
  say("Finding its Fulfill transaction…");
  const got = await fetchProof(address, q?.fulfillSignature);
  if (!got) return say("The request is marked fulfilled, but its Fulfill transaction isn't among its 100 most recent ones, so this page can't fetch the proof.");
  const r = verify(a.salt, a.root, a.slot, got.proof, requestMessage(request, a.slotHash), HEIGHT);
  const match = r.ok && equal(r.output, a.randomness), v = verdict(match, r);
  say("");
  show({
    ...v,
    text: v.lead + " This page trusts devnet's RPC for the account and its history, and the program for the slot hash: no RPC call can recompute it.",
    facts: [
      ["Request", link("address", address)],
      ["Fulfilled in", link("tx", got.sig)],
      ["Key slot", `${n(a.slot)} of 1,048,576`],
      ["Landed in", `Solana slot ${n(a.landed)}, whose hash is <code>${hex(a.slotHash)}</code>`],
      ["Key's root", `<code>${hex(a.root)}</code>`],
      ["Randomness on chain", `<code>${hex(a.randomness)}</code>`],
      ["Recomputed here", r.output ? `<code>${hex(r.output)}</code>` : "nothing: the climb missed the root"],
    ],
    proof: got.proof, nodes: r.nodes,
  });
  history.replaceState(null, "", "?r=" + encodeURIComponent(address));
}

// The account is closed: the inputs come from the node's copy, the proof from the Fulfill transaction when devnet has it.
async function fromNode(address, request, q, rpcError) {
  if (q.status === "pending") return say(`This request is still waiting for its oracle. It has key slot ${n(q.vrfSlot ?? 0)}.`);
  if (q.status === "cancelled") return say("This request was cancelled: the oracle missed its deadline, so the fee went back with the penalty. There is no roll to check.");
  if (!q.salt || !q.root || !q.slotHash || !q.proof || !q.randomness) return say("The site's node has this request, but not the inputs of its proof, so there is nothing to re-run.", true);
  let proof = unhex(q.proof), from = "the site's node";
  if (q.fulfillSignature && !rpcError) {
    say("The account is closed. Reading the proof from its Fulfill transaction…");
    try { const tx = await getTx(q.fulfillSignature), p = tx && findProof(tx, address); if (p) { proof = p; from = "its Fulfill transaction on devnet"; } } catch { /* keep the node's copy */ }
  }
  const r = verify(unhex(q.salt), unhex(q.root), q.vrfSlot, proof, requestMessage(request, unhex(q.slotHash)), HEIGHT);
  const match = r.ok && hex(r.output) === q.randomness, v = verdict(match, r);
  say("");
  show({
    ...v,
    text: v.lead + ` The request account has been closed, so its key, slot, slot hash and randomness come from the copy the site's node took when it answered, and the proof from ${from}.`,
    facts: [
      ["Request", link("address", address) + " <span class=\"sub\">closed</span>"],
      ...(q.fulfillSignature ? [["Fulfilled in", link("tx", q.fulfillSignature)]] : []),
      ["Key slot", `${n(q.vrfSlot)} of 1,048,576`],
      ["Landed in", `Solana slot ${n(q.requestedSlot)}, whose hash is <code>${api.esc(q.slotHash)}</code>`],
      ["Key's root", `<code>${api.esc(q.root)}</code>`],
      ["Randomness", `<code>${q.randomness}</code>`],
      ["Recomputed here", r.output ? `<code>${hex(r.output)}</code>` : "nothing: the climb missed the root"],
    ],
    proof, nodes: r.nodes,
  });
  history.replaceState(null, "", "?r=" + encodeURIComponent(address));
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  result.hidden = true;
  go.disabled = true;
  go.textContent = "Checking…";
  try { await check(input.value.trim()); }
  catch (err) { say(api.esc(err.message || "Something went wrong. Try again."), true); }
  finally { go.disabled = false; go.textContent = "Check the roll"; }
});
input.addEventListener("input", () => input.removeAttribute("aria-invalid"));

// A real opening from Anthropic's table-vrf tests, at the full 2^20 size.
$("sample").addEventListener("click", async () => {
  try {
    const s = await (await fetch("/sample.json")).json();
    const key = unhex(s.key), salt = key.slice(0, 16), root = key.slice(16), proof = unhex(s.proof);
    const r = verify(salt, root, s.slot, proof, unhex(s.message), HEIGHT);
    const match = r.ok && hex(r.output) === s.output;
    say("");
    show({
      ok: match,
      title: match ? "The sample checks out" : "The sample does not check out",
      text: `A real 656-byte proof from the tests of Anthropic's table-vrf crate (<a class="lnk" href="https://github.com/anthropics/crypto-notes/tree/main/notes/000013-pq-vrf" target="_blank" rel="noopener">note 000013</a>), on a full key of 1,048,576 slots. It isn't a Cryptomania request, so its message is empty rather than a request address and slot hash. Your browser re-ran ${r.nodes.length} hashes to the root and one more for the output, and compared it with the crate's.`,
      facts: [
        ["Key slot", n(s.slot)],
        ["Key's root", `<code>${hex(root)}</code>`],
        ["Output, from the crate", `<code>${s.output}</code>`],
        ["Recomputed here", r.output ? `<code>${hex(r.output)}</code>` : "nothing: the climb missed the root"],
      ],
      proof, nodes: r.nodes,
    });
  } catch {
    say("The sample didn't load. Reload the page and try again.", true);
  }
});

// Recent rolls to check, so the page never opens on an empty form alone.
api.requests(12).then((rows) => {
  const done = rows.filter((q) => q.status === "fulfilled").slice(0, 5);
  if (!done.length || !result.hidden) return;
  $("recentList").innerHTML = done.map((q) => `<li><a href="?r=${encodeURIComponent(q.request)}" data-r="${api.esc(q.request)}"><code>${api.esc(api.short(q.request, 6, 6))}</code><span>${q.answerMs != null ? "answered in " + api.dur(q.answerMs) : ""}</span><span>${q.at ? api.ago(q.at) : ""}</span></a></li>`).join("");
  $("recent").hidden = false;
}).catch(() => {});
$("recentList").addEventListener("click", (e) => {
  const a = e.target.closest("a[data-r]");
  if (!a || e.metaKey || e.ctrlKey || e.shiftKey) return;
  e.preventDefault();
  input.value = a.dataset.r;
  form.requestSubmit();
});

const pre = new URLSearchParams(location.search).get("r");
if (pre) { input.value = pre; form.requestSubmit(); }
