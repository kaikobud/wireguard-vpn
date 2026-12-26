// The job runner UI. Plan -> (confirm) -> start -> follow the job's own SSE stream.
// Everything from the server goes in with textContent (h()), never innerHTML: a log line is data.
import { h, focusCard } from "./cards.js";
import { post } from "./api.js";
import { rel, dur } from "./fmt.js";
import { toast } from "./toast.js";

const $ = (id) => document.getElementById(id);
const reduced = matchMedia("(prefers-reduced-motion: reduce)");

// What each job is, for the list. The server's plan has the authoritative text; this is the label.
const JOBS = [
  { kind: "monthly-check", label: "Monthly check", desc: "monthly-check.sh vpn · read-only" },
  { kind: "backup", label: "Backup + keep newest", desc: "backup.sh vpn → verify → delete older" },
  { kind: "upgrade", label: "Full-upgrade", desc: "apt-monthly unit: update, full-upgrade, autoremove" },
  { kind: "reboot", label: "Reboot server", desc: "watch it come back: new boot ID, services" },
  { kind: "agh-update", label: "AdGuard Home update", desc: "backup first, then AdGuard's own updater" },
  { kind: "speedtest", label: "Speed test", desc: "networkQuality · ~30 s, 140–240 MB · Mac side" },
];
const TIER = { "monthly-check": "read", speedtest: "read" };       // everything else asks first
const STEP_ICON = { wait: "○", run: "◐", ok: "✓", warn: "!", fail: "✕", skip: "–" };
const REBOOT_PHASES = [["scheduled", "going down"], ["offline", "offline"], ["ssh", "coming up"], ["services", "services"], ["done", "back"]];
const MAX_DOM_LINES = 2500;

let S = null;
let view = null;          // { id, es, lastSeq, job, ended }
let offset = 0;           // server clock - browser clock (s), for the reboot timer
let starting = false;

// ---------- snapshot -> list + attach ----------
export function renderJobs(s) {
  S = s;
  offset = s.now - Date.now() / 1000;
  const J = s.jobs || { running: null, recent: [] };
  const last = {};
  for (const j of [...J.recent].reverse()) last[j.kind] = j;          // newest wins
  for (const d of JOBS) updateRow(d, last[d.kind], J.running);
  $("jobs-sum").textContent = J.running ? `running: ${J.running.title}` : J.recent[0] ? `last: ${J.recent[0].title} · ${stateWord(J.recent[0].state)}` : "no jobs yet";
  $("s-jobs").dataset.level = J.running ? "info" : J.recent[0] ? lvl(J.recent[0].state) : "";
  // Follow the running job; otherwise keep showing the last one (its log replays from the server).
  const want = J.running?.id ?? view?.id ?? J.recent[0]?.id;
  if (want && want !== view?.id) attach(want);
}

function hint(kind) {
  const st = S?.server?.status, sl = S?.server?.slow;
  if (kind === "upgrade" && sl) return sl.updates.total ? [`${sl.updates.total} pending`, "warn"] : ["nothing pending", ""];
  if (kind === "reboot" && st) return st.reboot.required ? ["reboot pending", "warn"] : ["not needed", ""];
  if (kind === "agh-update") return S?.adguard?.update ? [`${S.adguard.update} available`, "warn"] : ["up to date", ""];
  if (kind === "backup" && S?.backup?.days != null) return [`newest ${S.backup.days} d old`, S.backup.days > 35 ? "warn" : ""];
  if (kind === "monthly-check" && S) return [`panel: ${S.summary.warn} warn`, S.summary.warn ? "warn" : ""];
  if (kind === "speedtest" && S?.speedtest?.last) return [`↓ ${S.speedtest.last.down_mbps.toFixed(0)} ↑ ${S.speedtest.last.up_mbps.toFixed(0)} Mb/s`, ""];
  return ["", ""];
}

// Rows are built once and updated in place: re-creating them every 2 s would drop keyboard focus.
const rows = {};
function buildRows() {
  $("jobs-list").replaceChildren(...JOBS.map((d) => {
    const tier = TIER[d.kind] || "risky";
    const r = {
      dot: h("span", { class: "s", "aria-hidden": "true" }),
      hint: h("div"), last: h("div", { class: "faint" }),
      btn: h("button", { class: "mini", "data-job": d.kind, "aria-label": `${d.label}: ${tier === "read" ? "run now" : "review and run"}` },
             tier === "read" ? "Run" : "Run…"),
    };
    rows[d.kind] = r;
    return h("li", { class: "job-row" }, r.dot,
      h("div", { class: "jr-main" },
        h("div", { class: "jr-l" }, d.label, h("span", { class: `tier t-${tier}` }, tier)),
        h("div", { class: "jr-d mono" }, d.desc)),
      h("div", { class: "jr-r mono" }, r.hint, r.last), r.btn);
  }));
}

function updateRow(d, last, running) {
  const r = rows[d.kind];
  const [htxt, hlv] = hint(d.kind);
  r.dot.dataset.level = last ? lvl(last.state) : "";
  r.hint.textContent = htxt;
  r.hint.className = hlv === "warn" ? "warn-t" : "";
  r.last.textContent = last ? `${stateWord(last.state)} · ${rel(last.ended || last.started, S.now)}` : "never run here";
  r.btn.disabled = !!running || !S?.tunnel.connected;
  r.btn.title = running ? `${running.title} is running` : !S?.tunnel.connected ? "tunnel is down"
    : TIER[d.kind] ? "Runs now (read-only)" : "Shows exactly what will happen first";
}

const lvl = (st) => ({ ok: "ok", warn: "warn", failed: "bad", running: "info" })[st] || "";
const stateWord = (st) => ({ ok: "ok", warn: "warnings", failed: "failed", running: "running" })[st] || st;

// ---------- plan -> confirm -> start ----------
export async function runJob(kind) {
  if (starting) return;
  if (S?.jobs?.running) { focusCard("jobs"); toast(`${S.jobs.running.title} is still running`); return; }
  starting = true;
  try {
    const { plan } = await post("/api/job/plan", { kind });
    if (plan.tier === "read") await start(plan);
    else confirmPlan(plan);
  } catch (e) { toast(`Can't start: ${e.message}`); }
  finally { starting = false; }
}

async function start(plan) {
  try {
    const { job } = await post("/api/job/start", { plan: plan.id });
    attach(job.id, job);
    focusCard("jobs");
  } catch (e) { toast(`Didn't start: ${e.message}`); }
}

/** The confirmation names exactly what will happen (the server's plan), the commands behind it, and
 *  side effects. Cancel has focus, so Enter on a stray keypress never reboots anything. */
function confirmPlan(plan) {
  const go = h("button", { class: "btn danger", type: "button" }, plan.button);
  const cancel = h("button", { class: "btn ghost", type: "button" }, "Cancel");
  const ttl = h("span", { class: "ttl mono" });
  const dlg = h("dialog", { class: "confirm", "aria-labelledby": "cf-title", "aria-describedby": "cf-what" },
    h("header", {}, h("span", { class: `tier t-${plan.tier}` }, plan.tier), h("h2", { id: "cf-title" }, plan.title)),
    h("div", { class: "lbl" }, "What will happen"),
    h("ol", { class: "cf-what", id: "cf-what" }, plan.what.map((w) => h("li", {}, w))),
    h("div", { class: "lbl" }, "Commands"),
    h("pre", { class: "cf-cmds mono" }, plan.commands.map((c) => h("div", {}, c))),
    plan.notes.length ? h("ul", { class: "cf-notes" }, plan.notes.map((n) => h("li", {}, n))) : null,
    h("footer", {}, ttl, cancel, go));
  go.addEventListener("click", () => dlg.close("go"));
  cancel.addEventListener("click", () => dlg.close("cancel"));
  document.body.append(dlg);
  const t0 = Date.now();
  const tickTtl = () => {
    const left = Math.max(0, plan.ttl_s - Math.floor((Date.now() - t0) / 1000));
    ttl.textContent = left ? `valid ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` : "expired: open it again";
    go.disabled = !left;
  };
  tickTtl();
  const timer = setInterval(tickTtl, 250);
  dlg.addEventListener("close", () => {        // Esc closes with returnValue "" = cancel
    clearInterval(timer);
    if (dlg.returnValue === "go") start(plan);
    dlg.remove();
  });
  dlg.showModal();
  cancel.focus();
}

// ---------- one job's live log ----------
function attach(id, summary = null) {
  if (view?.id === id) return;
  view?.es?.close();
  $("job-log").replaceChildren();
  view = { id, es: null, lastSeq: 0, job: summary, ended: false };
  if (summary) renderJob(summary);
  const es = new EventSource(`/api/job/${id}/stream`);
  view.es = es;
  const mine = view;
  es.addEventListener("line", (e) => { if (view === mine) addLine(JSON.parse(e.data)); });
  es.addEventListener("job", (e) => { if (view === mine) renderJob(JSON.parse(e.data)); });
  es.addEventListener("end", () => { mine.ended = true; es.close(); });
  // A non-200 (the panel restarted and the job is gone) closes the EventSource for good.
  es.onerror = () => { if (es.readyState === EventSource.CLOSED && view === mine && !mine.ended) $("job-result").textContent = "log unavailable (panel restarted?)"; };
}

function addLine(l) {
  if (l.seq <= view.lastSeq) return;            // a reconnect never duplicates lines (Last-Event-ID)
  view.lastSeq = l.seq;
  const box = $("job-log");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 24;
  box.append(h("div", { class: "ln", dataset: { k: l.k } }, h("span", { class: "t" }, l.t.toFixed(1)), h("span", { class: "x" }, l.text)));
  while (box.childElementCount > MAX_DOM_LINES) box.firstElementChild.remove();
  if (atBottom) box.scrollTop = box.scrollHeight;    // follow the tail unless I scrolled up to read
}

function renderJob(j) {
  view.job = j;
  const card = $("jobs-card");
  card.dataset.job = j.state;
  $("job-title").textContent = j.title;
  const chip = $("job-state");
  chip.textContent = stateWord(j.state);
  chip.dataset.level = lvl(j.state);
  $("job-steps").replaceChildren(...j.steps.map((s) =>
    h("li", { dataset: { state: s.state }, title: s.detail || s.label },
      h("i", { "aria-hidden": "true" }, STEP_ICON[s.state] || "○"), h("span", {}, s.label), s.detail ? h("small", { class: "mono" }, s.detail) : null)));
  const res = $("job-result");
  res.dataset.state = j.state;
  res.textContent = j.state === "running" ? "" : j.result;
  $("job-reboot").hidden = j.kind !== "reboot" || !j.progress;
  tickClock();
}

/** Elapsed time for the job header and the reboot timer: ticks locally, on the server's clock. */
function tickClock() {
  const j = view?.job;
  if (!j) return;
  const now = Date.now() / 1000 + offset;
  $("job-elapsed").textContent = dur((j.ended || now) - j.started);
  const p = j.progress;
  if (j.kind !== "reboot" || !p) return;
  const end = p.done_at || (j.state !== "running" ? j.ended : now);
  const t = end - p.reboot_at;
  $("rb-time").textContent = t < 0 ? `−${Math.ceil(-t)}` : `${Math.floor(t / 60)}:${String(Math.floor(t % 60)).padStart(2, "0")}`;
  const idx = REBOOT_PHASES.findIndex(([k]) => k === p.phase);
  $("rb-rail").replaceChildren(...REBOOT_PHASES.map(([k, label], i) =>
    h("li", { class: i < idx || p.phase === "done" ? "past" : i === idx ? "now" : "" }, label)));
  $("rb-note").textContent = p.phase === "done" ? `ping back after ${Math.round(p.ping_at - p.reboot_at)} s`
    : p.phase === "offline" ? "the Mac has no internet until the server is back (full tunnel)"
    : p.phase === "scheduled" ? "systemctl reboot fires on the server…" : "";
}
setInterval(tickClock, reduced.matches ? 1000 : 250);

/** Status-pill text while a job runs (main.js shows it above warnings). */
export function jobStatus(s) {
  const r = s.jobs?.running;
  if (!r) return null;
  if (r.kind === "reboot" && r.progress) {
    const t = Math.max(0, Math.round(s.now - r.progress.reboot_at));
    return { level: "warn", text: `Server rebooting · ${t} s` };
  }
  return { level: "", text: `${r.title} running…` };
}

export function jobCommands(s) {
  const list = [];
  if (s?.tunnel.connected && !s.jobs?.running)
    for (const d of JOBS) list.push({ label: `Job: ${d.label}${TIER[d.kind] ? "" : "…"}`, tier: TIER[d.kind] || "risky", run: () => runJob(d.kind) });
  if (view) list.push({ label: "Show job log", tier: "jump", run: () => focusCard("jobs") });
  return list;
}

export function initJobs() {
  buildRows();
  // One delegated handler: any [data-job] button anywhere (Jobs card, Updates, Backup) starts that job.
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-job]");
    if (b && !b.disabled) runJob(b.dataset.job);
  });
}
