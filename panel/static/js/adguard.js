// AdGuard Home card + query log.
// The query log is attacker-influenced text: any web page can make my Mac look up any name, and
// DNS names can carry arbitrary bytes. So every domain goes into the DOM with textContent (h()),
// and block/unblock sends it to the panel server, which validates it before it becomes a rule.
import { h } from "./cards.js";
import { tick, rel } from "./fmt.js";
import { action } from "./api.js";
import { toast } from "./toast.js";

const $ = (id) => document.getElementById(id);
const set = (id, text) => { $(id).textContent = text; };
const int = (n) => (n == null ? "—" : Math.round(n).toLocaleString("en-US"));
let A = null;                 // latest snapshot.adguard
let lastUndo = null;          // {id, label, at} for the palette's "Undo last AdGuard change"

// ---------- card ----------
export function renderAdGuard(s) {
  A = s.adguard;
  const a = A, st = a.status, sx = a.stats, f = a.filtering;
  const card = $("agh-card");
  card.dataset.state = a.state;
  renderGate(a);
  const ok = a.state === "ok" || (st && a.state !== "tunnel-down");
  card.classList.toggle("stale", !!st && a.state !== "ok");
  $("agh-pause").hidden = $("agh-prot").hidden = !st || a.state !== "ok";   // nothing to pause without a working API
  syncLog(a.state);
  if (!st || !sx) { dotLevel(a, null); return; }

  set("agh-ver", st.version);
  renderProtection(st);
  // headline: share of all queries in the stats window that the filter lists blocked
  tick($("agh-pct"), sx.blocked_pct, (v) => v.toFixed(1));
  set("agh-of", `${int(sx.blocked)} of ${int(sx.queries)} queries blocked · 24 h`);
  set("agh-avg", `${sx.avg_ms} ms`);
  const up = sx.upstreams[0];
  set("agh-up", up ? `${hostOf(up.name)}${up.avg_ms != null ? ` · ${Math.round(up.avg_ms)} ms` : ""}` : "—");
  bars($("agh-bars"), sx.hourly, sx.hourly_blocked);
  topList($("agh-top-blocked"), sx.top_blocked, true);
  topList($("agh-top-queried"), sx.top_queried, false);

  if (f) {
    $("agh-lists").replaceChildren(...f.lists.filter((l) => l.enabled || l.rules).map((l) =>
      h("li", { class: l.enabled ? "" : "off" },
        h("span", { class: "s", dataset: { level: !l.enabled ? "info" : f.stale.includes(l.name) ? "warn" : "ok" } }),
        h("span", { class: "u-l", title: l.host }, l.name),
        h("span", { class: "u-r mono" }, l.enabled ? `${int(l.rules)} rules · ${l.updated ? rel(l.updated, s.now) : "never"}` : "off"))));
    set("agh-rules", f.user_rules.length ? `${f.user_rules.length} · ${f.user_rules.slice(-2).join("  ")}` : "none");
    $("agh-rules").title = f.user_rules.join("\n");
  }
  const upd = a.update;
  set("agh-update", upd ? `${upd} available: Jobs → AdGuard Home update (backs up first)`
    : a.version?.checked ? `${st.version} is the newest` : "update check off");
  $("agh-update").classList.toggle("warn-t", !!upd);
  dotLevel(a, ok);
}

function dotLevel(a, ok) {
  // The dot: health lines that point at this card (resolves / blocks / version) plus live state.
  const st = a.status;
  let lv = null;
  if (a.state === "auth" || a.state === "no-creds" || a.state === "unreachable" || a.state === "error") lv = "warn";
  else if (st && (!st.protection || a.update || a.filtering?.stale.length)) lv = "warn";
  else if (ok) lv = "ok";
  $("s-adguard").dataset.level = lv ?? "";
}

const hostOf = (u) => { try { return new URL(u).hostname; } catch { return u; } };

function renderProtection(st) {
  const pill = $("agh-prot"), btn = $("agh-pause");
  const paused = !st.protection;
  pill.dataset.level = paused ? (st.paused_until ? "warn" : "bad") : "ok";
  btn.textContent = paused ? "Resume" : "Pause 10 min";
  btn.dataset.act = paused ? "agh-resume" : "agh-pause";
  btn.disabled = false;
  countdown();
}

/** Re-run every second: the pause pill counts down locally (paused_until is an absolute time). */
export function countdown() {
  const st = A?.status;
  if (!st) return;
  const pill = $("agh-prot");
  if (st.protection) { pill.textContent = "protecting"; return; }
  if (!st.paused_until) { pill.textContent = "protection off"; return; }
  const left = Math.max(0, Math.round(st.paused_until - Date.now() / 1000));
  pill.textContent = `paused · ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
}

export function pauseText(a = A) {
  const st = a?.status;
  if (!st || st.protection || a.state !== "ok") return null;
  if (!st.paused_until) return "AdGuard protection off";
  const left = Math.max(0, Math.round(st.paused_until - Date.now() / 1000));
  return `AdGuard paused · ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
}

/** 24 hourly bars: total queries, with the blocked part filled. */
function bars(box, total, blocked) {
  const max = Math.max(1, ...total);
  if (box.children.length !== total.length) box.replaceChildren(...total.map(() => h("i", {}, h("b"))));
  total.forEach((v, i) => {
    const el = box.children[i];
    el.style.height = `${Math.max(3, (v / max) * 100)}%`;
    el.firstChild.style.height = `${v ? ((blocked[i] ?? 0) / v) * 100 : 0}%`;
    const ago = total.length - 1 - i;
    el.title = `${ago ? `${ago} h ago` : "this hour"}: ${int(v)} queries, ${int(blocked[i])} blocked`;
  });
  box.setAttribute("aria-label", `DNS queries per hour, last ${total.length} hours`);
}

function topList(ul, items, blocked) {
  const max = Math.max(1, ...items.map((i) => i.count));
  ul.replaceChildren(...items.slice(0, 7).map((i) => {
    const bar = h("i");
    bar.style.width = `${(i.count / max) * 100}%`;     // CSSOM, not a style="" attribute: the CSP blocks those
    return h("li", {}, h("span", { class: "d", title: i.name }, i.name), h("span", { class: "n mono" }, int(i.count)),
      domainBtn(i.name, blocked), bar);
  }));
  if (!items.length) ul.replaceChildren(h("li", { class: "empty" }, "nothing yet"));
}

function domainBtn(domain, isBlocked) {
  const act = isBlocked ? "unblock" : "block";
  return h("button", { class: "act", title: `${act} ${domain} (adds a custom rule; undo for 10 min)`,
    onclick: (e) => { e.stopPropagation(); setDomain(domain, act); } }, act);
}

// ---------- gate: no Keychain item / wrong password / unreachable ----------
function renderGate(a) {
  const g = $("agh-gate");
  const show = ["no-creds", "auth", "unreachable", "error"].includes(a.state) || (a.state === "pending" && !a.status);
  g.hidden = !show;
  if (!show) return;
  const T = {
    "no-creds": ["AdGuard login not in Keychain",
      "The panel reads the AdGuard Home login from the macOS Keychain, never from a file. Add it once in Terminal (it asks for the password, so it never lands in shell history):", a.setup_cmd],
    "auth": ["AdGuard rejected the login",
      `${a.detail}. The panel stopped trying: 5 failed logins lock this Mac out of AdGuard (dashboard included) for 15 min. Fix the Keychain item, then Retry:`, a.setup_cmd],
    "unreachable": ["Can't reach AdGuard Home", `${a.detail}. Retrying in ${a.retry_in_s} s (backoff).`, "curl -s -o /dev/null -w '%{http_code}' http://10.8.0.1/control/status"],
    "error": ["AdGuard answered something unexpected", a.detail, null],
    "pending": ["Connecting to AdGuard Home…", "First request over the tunnel to http://10.8.0.1.", null],
  }[a.state];
  set("agh-gate-t", T[0]);
  set("agh-gate-p", T[1]);
  $("agh-gate-cmd").hidden = !T[2];
  set("agh-gate-cmd", T[2] ?? "");
  $("agh-gate-copy").hidden = !T[2];
  $("agh-gate-retry").hidden = a.state === "pending";
}

// ---------- actions ----------
async function run(name, params, okMsg) {
  try {
    const r = await action(name, params);
    if (r.undo) {
      lastUndo = { id: r.undo, label: r.detail, at: Date.now() };
      toast(okMsg ?? r.detail, { action: { label: "Undo", run: () => undo(r.undo) } });
    } else toast(okMsg ?? r.detail);
    return r;
  } catch (e) { toast(`AdGuard: ${e.message}`); return null; }
}
async function undo(id) {
  const r = await run("agh-undo", { id });
  if (r && lastUndo?.id === id) lastUndo = null;
  loadLog(true);
}
export async function setDomain(domain, act) {
  const r = await run(`agh-${act}`, { domain });
  if (r) loadLog(true);
}
export const togglePause = async () => {
  const btn = $("agh-pause"); btn.disabled = true;
  await run(btn.dataset.act || "agh-pause");
  btn.disabled = false;
};
export const retry = () => run("agh-retry");

// ---------- query log ----------
const LOG_MSG = { "no-creds": "Needs the AdGuard login (see the AdGuard card).", "auth": "AdGuard rejected the login (see the AdGuard card).",
                  "unreachable": "AdGuard Home not reachable; retrying.", "error": "AdGuard answered something unexpected.",
                  "tunnel-down": "Tunnel down: no query log." };
let logState = null;
/** React to AdGuard's state at once: load when it becomes usable, explain when it isn't. */
function syncLog(state) {
  if (state === logState) return;
  logState = state;
  if (state === "ok") loadLog();
  else if (LOG_MSG[state]) showLogState(LOG_MSG[state]);
}

let logTimer = null, logBusy = false, logVisible = false, lastQ = null, debounce = null;
const openRows = new Set();

export function initAdGuard() {
  $("agh-pause").addEventListener("click", togglePause);
  $("agh-gate-retry").addEventListener("click", retry);
  $("agh-gate-copy").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("agh-gate-cmd").textContent); toast("Copied: paste it into Terminal");
  });
  $("ql-search").addEventListener("input", () => { clearTimeout(debounce); debounce = setTimeout(() => loadLog(true), 300); });
  $("ql-search").addEventListener("keydown", (e) => { if (e.key === "Escape") { e.target.value = ""; loadLog(true); e.target.blur(); } });
  for (const b of document.querySelectorAll("#ql-filter button"))
    b.addEventListener("click", () => {
      document.querySelectorAll("#ql-filter button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      loadLog(true);
    });
  // Only fetch while the log is on screen and the tab is visible: zero cost otherwise.
  new IntersectionObserver((es) => { logVisible = es.some((e) => e.isIntersecting); if (logVisible) loadLog(); })
    .observe($("ql-card"));
  setInterval(countdown, 1000);
  logTimer = setInterval(() => loadLog(), 10000);
}

export function focusSearch() {
  $("ql-card").scrollIntoView({ block: "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  $("ql-search").focus();
}
export function setLogFilter(blocked) {
  document.querySelectorAll("#ql-filter button").forEach((x) => x.setAttribute("aria-pressed", String((x.dataset.v === "1") === blocked)));
  focusSearch(); loadLog(true);
}

export async function loadLog(force = false) {
  if (document.hidden || logBusy || (!logVisible && !force)) return;
  if (!A || A.state !== "ok") return;                 // syncLog() shows why
  const search = $("ql-search").value.trim();
  const blocked = document.querySelector("#ql-filter [aria-pressed=true]")?.dataset.v === "1";
  const q = `search=${encodeURIComponent(search)}&blocked=${blocked ? 1 : 0}&limit=60`;
  logBusy = true;
  $("ql-card").classList.add("loading");
  try {
    const r = await fetch(`/api/adguard/querylog?${q}`, { credentials: "same-origin" });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) { showLogState(body.detail || `${r.status} ${r.statusText}`); return; }
    renderLog(body, search, blocked, q !== lastQ);
    lastQ = q;
  } catch (e) { showLogState(`Panel unreachable: ${e.message}`); }
  finally { logBusy = false; $("ql-card").classList.remove("loading"); }
}

function showLogState(msg) {
  $("ql-rows").replaceChildren(h("div", { class: "ql-empty" }, msg));
}

const hms = (t) => (t ? new Date(t * 1000).toLocaleTimeString("en-GB") : "—");
const rowKey = (r) => `${r.t}|${r.domain}|${r.type}`;
const prevKeys = new Set();

function renderLog(d, search, blocked, newQuery) {
  set("ql-meta", `${d.rows.length} newest${search ? ` matching “${search}”` : ""}${blocked ? ", blocked only" : ""} · oldest shown ${d.oldest ? rel(d.oldest, Date.now() / 1000) : "—"}`);
  if (!d.rows.length) {
    showLogState(search ? `No queries match “${search}” in the log (kept 7 days).` : blocked ? "Nothing blocked in the log (kept 7 days)." : "The query log is empty.");
    return;
  }
  const fresh = newQuery ? new Set() : new Set(d.rows.map(rowKey).filter((k) => prevKeys.size && !prevKeys.has(k)));
  prevKeys.clear(); d.rows.forEach((r) => prevKeys.add(rowKey(r)));
  $("ql-rows").replaceChildren(...d.rows.map((r) => logRow(r, fresh.has(rowKey(r)))));
}

function logRow(r, isNew) {
  const key = rowKey(r);
  const lv = r.blocked ? "bad" : r.allowed ? "ok" : "";
  const label = r.blocked ? "blocked" : r.allowed ? "allowed" : r.reason === "NotFilteredNotFound" ? "" : r.reason_text;
  const name = r.unicode && r.unicode !== r.domain ? `${r.unicode} (${r.domain})` : r.domain;
  const row = h("div", { class: `ql-row${openRows.has(key) ? " open" : ""}${isNew ? " new" : ""}`, role: "listitem" },
    h("button", { class: "ql-main", "aria-expanded": String(openRows.has(key)) },
      h("span", { class: "t mono" }, hms(r.t)),
      h("span", { class: "d", title: name }, name, h("small", {}, r.type)),
      h("span", { class: "chip", dataset: { level: lv } }, label),
      h("span", { class: "ms mono" }, r.cached ? "cache" : `${r.ms < 10 ? r.ms.toFixed(1) : Math.round(r.ms)} ms`)),
    domainBtn(r.domain, r.blocked),
    h("div", { class: "ql-more mono" },
      r.rule ? h("div", {}, h("span", {}, "rule "), h("code", {}, r.rule), ` · ${r.list ?? ""}`) : null,
      h("div", {}, h("span", {}, "answer "), r.answer.length ? r.answer.join(" · ") : r.status),
      h("div", {}, h("span", {}, "via "), r.upstream ? hostOf(r.upstream) : r.blocked ? "answered by AdGuard (never left the server)" : "—",
        ` · client ${r.client} · ${r.reason}`)));
  const btn = row.querySelector(".ql-main");
  btn.addEventListener("click", () => {
    const o = row.classList.toggle("open"); btn.setAttribute("aria-expanded", String(o));
    o ? openRows.add(key) : openRows.delete(key);
  });
  return row;
}

// ---------- palette ----------
export function aghCommands(S) {
  const list = [];
  const a = S?.adguard;
  if (!a) return list;
  if (a.state === "ok" && a.status) {
    if (a.status.protection) list.push({ label: "AdGuard: pause protection for 10 min", tier: "safe", run: togglePause });
    else list.push({ label: "AdGuard: resume protection now", tier: "safe", run: togglePause });
  }
  if (lastUndo && Date.now() - lastUndo.at < 600000)
    list.push({ label: `AdGuard: undo “${lastUndo.label}”`, tier: "safe", run: () => undo(lastUndo.id) });
  list.push({ label: "AdGuard: search query log  (/)", tier: "view", run: focusSearch });
  list.push({ label: "AdGuard: show blocked queries", tier: "view", run: () => setLogFilter(true) });
  if (["auth", "no-creds", "error", "unreachable"].includes(a.state))
    list.push({ label: "AdGuard: retry login from Keychain", tier: "read", run: retry });
  list.push({ label: "Copy AdGuard Keychain setup command", tier: "copy", run: async () => {
    await navigator.clipboard.writeText(a.setup_cmd); toast("Copied: paste it into Terminal"); } });
  return list;
}
