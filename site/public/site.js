// Every page: copy buttons, the ··· menu, code tabs, and on the docs the section you're reading lit in the contents.
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  e.stopPropagation(); // a copy button inside a clickable row copies, it doesn't open the row
  const target = document.getElementById(b.dataset.copy);
  const text = b.dataset.text || target?.textContent || "";
  const label = b.getAttribute("aria-label");
  try {
    await navigator.clipboard.writeText(text);
    b.dataset.done = "";
    b.setAttribute("aria-label", "Copied");
    setTimeout(() => { delete b.dataset.done; b.setAttribute("aria-label", label); }, 1600);
  } catch {
    if (target) getSelection().selectAllChildren(target); // no clipboard access: select it so Ctrl+C works
  }
});

// The ··· menu: opens on click, closes on a pick, an outside click or Esc, and stays lit while you're on one of its pages.
const moreBtn = document.querySelector(".more-btn"), menu = document.getElementById("moreMenu");
if (moreBtn && menu) {
  const here = location.pathname.replace(/\/$/, "") || "/";
  for (const a of menu.querySelectorAll("a")) {
    const u = new URL(a.href, location.href);
    if (u.origin === location.origin && !u.hash && (u.pathname.replace(/\/$/, "") || "/") === here) {
      a.setAttribute("aria-current", "page");
      if (getComputedStyle(a).display !== "none") moreBtn.dataset.on = "";
    }
  }
  const open = (on) => { menu.hidden = !on; moreBtn.setAttribute("aria-expanded", String(on)); };
  moreBtn.addEventListener("click", (e) => { e.stopPropagation(); open(menu.hidden); if (!menu.hidden) menu.querySelector("a:not([hidden])")?.focus({ preventScroll: true }); });
  menu.addEventListener("click", (e) => { if (e.target.closest("a")) open(false); });
  document.addEventListener("click", (e) => { if (!menu.hidden && !menu.contains(e.target)) open(false); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !menu.hidden) { open(false); moreBtn.focus(); } });
  menu.addEventListener("focusout", (e) => { if (!menu.hidden && !menu.contains(e.relatedTarget) && e.relatedTarget !== moreBtn) open(false); });
}

// Code tabs: one panel per language; the copy button copies the open one.
for (const tabs of document.querySelectorAll("[data-tabs]")) {
  const buttons = [...tabs.querySelectorAll("[role=tab]")];
  const show = (b, focus) => {
    for (const x of buttons) {
      const on = x === b;
      x.setAttribute("aria-selected", String(on));
      x.tabIndex = on ? 0 : -1;
      document.getElementById(x.getAttribute("aria-controls")).hidden = !on;
    }
    const cp = tabs.closest(".code")?.querySelector(".cp");
    if (cp) cp.dataset.copy = b.dataset.code;
    if (focus) b.focus();
  };
  buttons.forEach((b, i) => {
    b.addEventListener("click", () => show(b));
    b.addEventListener("keydown", (e) => {
      const k = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
      if (k) { e.preventDefault(); show(buttons[(i + k + buttons.length) % buttons.length], true); }
    });
  });
}

const sections = [...document.querySelectorAll(".prose > section[id]")];
if (sections.length) {
  const links = [...document.querySelectorAll(".toc a, .toc-m a")];
  const strip = document.querySelector(".toc-m ol");
  const ids = new Set(sections.map((s) => s.id));
  const mark = (id) => {
    for (const a of links) {
      const on = a.getAttribute("href") === "#" + id;
      on ? a.setAttribute("aria-current", "true") : a.removeAttribute("aria-current");
      if (on && strip && a.closest(".toc-m") && strip.scrollWidth > strip.clientWidth) strip.scrollTo({ left: a.offsetLeft - 16, behavior: "smooth" });
    }
  };
  const spy = () => {
    const line = innerHeight * 0.3;
    let cur = sections[0].id;
    for (const s of sections) if (s.getBoundingClientRect().top <= line) cur = s.id;
    if (innerHeight + scrollY >= document.documentElement.scrollHeight - 4) cur = sections[sections.length - 1].id;
    if (ids.has(cur)) mark(cur);
  };
  let queued = false;
  addEventListener("scroll", () => { if (!queued) { queued = true; requestAnimationFrame(() => { queued = false; spy(); }); } }, { passive: true });
  spy();
}
