// Wires the page to the panel server's SSE stream and renders each state snapshot.
import { startLink } from "./link.js";
import { spark } from "./spark.js";
import { tick, mbps, ago, hhmm } from "./fmt.js";
import { action } from "./api.js";
import { togglePalette, paletteOpen } from "./palette.js";
import { renderServer, focusCard, cardLevel } from "./cards.js";
import { renderAdGuard, initAdGuard, aghCommands, focusSearch, pauseText, loadLog } from "./adguard.js";
import { toast } from "./toast.js";
import { renderJobs, initJobs, jobCommands, jobStatus } from "./jobs.js";
import { renderSpeed } from "./speed.js";
import { renderAlerts, initAlerts, alertCommands } from "./alerts.js";
import { initTeach, toggleTeach } from "./teach.js";
import { GOTO, gotoKey, toggleKeys, keysOpen } from "./keys.js";

const $ = (id) => document.getElementById(id);
let S = null;                      // latest snapshot from the server
let es = null;                     // EventSource
let lastMsg = 0;
let offline = false;
const HS_OK = 180, HS_WARN = 300;  // same as config.py

// ---------- live data: only while the tab is visible ----------
function connect() {
  if (es) return;
  es = new EventSource("/api/stream");
  es.addEventListener("state", (e) => { lastMsg = Date.now(); setOffline(false); S = JSON.parse(e.data); render(S); });
  es.onerror = () => { if (es.readyState === EventSource.CLOSED) { es = null; setTimeout(connect, 3000); } setOffline(true); };
}
function disconnect() { es?.close(); es = null; }
// Hidden tab -> close the stream -> the server has no subscribers -> it stops polling entirely.
document.addEventListener("visibilitychange", () => (document.hidden ? disconnect() : connect()));
setInterval(() => document.body.classList.toggle("stale", !!S && !document.hidden && Date.now() - lastMsg > 8000), 1000);

function setOffline(v) {
  if (v && Date.now() - lastMsg < 5000) return;   // a single dropped event isn't "offline"
  offline = v;
  $("offline-state").hidden = !v;
  if (v) setStatus("bad", "Panel offline");
}

// ---------- derived values ----------
function linkHealth(s) {
  if (!s || !s.tunnel.connected) return "bad";
  const a = s.handshake.age_s;
  if (a == null) return s.ssh.ok === false ? "warn" : "idle";
  return a <= HS_OK ? "ok" : a <= HS_WARN ? "warn" : "bad";
}
const dot = (id, level) => { $(id).dataset.level = level ?? ""; };
function setStatus(level, text) { $("status").dataset.level = level; $("status-txt").textContent = text; }

// ---------- render ----------
function render(s) {
  if (!s.ready) { setStatus("", "Collecting…"); return; }   // nothing measured yet: don't claim "down"
  document.body.classList.remove("booting");
  const t = s.tunnel, up = t.connected;
  $("mode-badge").hidden = s.mode !== "demo";

  // overall status: the monthly-check warning count, plus the live link (which the script can't see)
  const w = s.summary.warn, link = linkHealth(s), job = jobStatus(s);
  if (job?.level === "warn") setStatus("warn", job.text);       // a reboot explains every other symptom
  else if (!up) setStatus("bad", "Tunnel down");
  else if (w) setStatus("warn", `${w} warning${w > 1 ? "s" : ""}`);
  else if (pauseText(s.adguard)) setStatus("warn", pauseText(s.adguard));
  else if (link === "warn" || link === "bad") setStatus("warn", "Link degraded");
  else if (job) setStatus(job.level, job.text);
  else if (s.summary.pending) setStatus("", "Checking server…");
  else setStatus("ok", "All systems nominal");
  $("counts").textContent = `${s.summary.ok} ok · ${w} warn · ${s.summary.info} info`;

  // hero
  $("iface").textContent = t.interface ?? "—";
  tick($("rtt"), s.rtt_ms, (v) => v.toFixed(1));
  tick($("dn"), up ? s.rate_mbps.down : null, mbps);
  tick($("up"), up ? s.rate_mbps.up : null, mbps);
  $("hs").textContent = ago(s.handshake.age_s);
  $("down-state").hidden = up || offline;
  $("down-detail").textContent = `${s.config.tunnel} is ${t.state.toLowerCase()}.`;
  labels(s.config);
  if (up) { $("connect-btn").disabled = false; $("connect-msg").textContent = ""; }

  // cards
  tick($("c-dn"), up ? s.rate_mbps.down : null, mbps);
  tick($("c-up"), up ? s.rate_mbps.up : null, mbps);
  spark($("sp-tp"), s.hist.down, { fill: true, alt: s.hist.up });
  dot("s-throughput", up ? "ok" : "bad");

  tick($("c-rtt"), s.rtt_ms, (v) => v.toFixed(0));
  spark($("sp-rtt"), s.hist.rtt, { min: 0 });
  dot("s-rtt", !up ? "bad" : s.rtt_ms == null ? "warn" : s.rtt_ms < 150 ? "ok" : "warn");

  $("c-ip").textContent = s.exit_ip.ip ?? "—";
  $("c-ip-exp").textContent = s.exit_ip.expected;
  $("c-ip-at").textContent = s.exit_ip.checked_at ? `${ago(Math.round(s.now - s.exit_ip.checked_at))} ago` : "—";
  dot("s-exit", cardLevel(s, "exit"));

  $("c-tun").textContent = t.state;
  $("c-iface").textContent = t.interface ?? "—";
  $("c-since").textContent = hhmm(t.since);
  dot("s-tunnel", up ? "ok" : "bad");

  const b = s.backup;
  $("c-bdays").textContent = b.days ?? "—";
  $("c-bunit").textContent = b.days === 1 ? "day old" : "days old";
  $("c-bcount").textContent = `${b.count} in ~/vpn-backups`;
  $("c-agekey").textContent = s.age_key ? `present ✓ · age ${s.age_version ?? "?"}` : "MISSING";
  dot("s-backup", cardLevel(s, "backup"));

  renderServer(s, linkHealth(s));
  renderAdGuard(s);
  renderJobs(s);
  renderSpeed(s);
  renderAlerts(s);
}

/** Names from panel/settings.json (config.py): the tunnel, the two ends of the link. textContent only. */
let labelsKey = "";
function labels(c) {
  const key = JSON.stringify(c);
  if (key === labelsKey) return;
  labelsKey = key;
  $("brand-name").textContent = c.tunnel;
  document.title = `${c.tunnel} · ops`;
  $("here-label").textContent = c.here_label.toUpperCase();
  $("server-label").textContent = c.server_label.toUpperCase();
  $("server-pub").textContent = c.public_ip ? ` · ${c.public_ip}` : "";
  $("hero").setAttribute("aria-label", `Tunnel between ${c.here_label} and ${c.server_label}`);
  $("connect-btn").textContent = `Connect ${c.tunnel}`;
  $("tunnel-cmd").textContent = `scutil --nc status ${c.tunnel}`;
}

// ---------- actions ----------
async function connectTunnel() {
  const btn = $("connect-btn"); btn.disabled = true; $("connect-msg").textContent = `Starting ${S?.config.tunnel ?? "the tunnel"}… (takes a few seconds)`;
  try { await action("tunnel-connect"); toast("Tunnel starting"); }
  catch (e) { btn.disabled = false; $("connect-msg").textContent = `Failed: ${e.message}`; }
}
async function refresh() {
  if (!S?.tunnel.connected) { toast("Tunnel is down: nothing to refresh"); return; }
  try { await action("refresh-server"); loadLog(true); toast("Refreshing server checks…"); }
  catch (e) { toast(`Refresh failed: ${e.message}`); }
}
function toggleTheme() {
  const t = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("vpnpanel-theme", t); } catch {}
}
function teach() { toast(toggleTeach() ? "Teach me: on (the why under every card)" : "Teach me: off"); }

/** Every action the panel has, for ⌘K. `keys` = the shortcut shown next to it (keys.js). */
function commands() {
  const up = S?.tunnel.connected;
  const list = [];
  if (S && !up) list.push({ label: `Connect tunnel (${S.config.tunnel})`, tier: "safe", run: connectTunnel });
  if (up) list.push({ label: "Refresh server checks", tier: "read", keys: "R", run: refresh });
  list.push(...jobCommands(S));
  list.push(...aghCommands(S));
  list.push(...alertCommands());
  list.push({ label: "Toggle teach me", tier: "view", keys: "E", run: teach });
  list.push({ label: "Toggle theme", tier: "view", keys: "T", run: toggleTheme });
  list.push({ label: "Keyboard shortcuts", tier: "view", keys: "?", run: toggleKeys });
  const names = [["throughput", "Throughput"], ["rtt", "RTT"], ["exit", "Exit IP"], ["tunnel", "Tunnel"],
                 ...Object.values(GOTO).filter(([c]) => c !== "jobs"), ["jobs", "Jobs"]];
  for (const [card, name] of names)
    list.push({ label: `Go to ${name}`, tier: "jump", keys: card === "jobs" ? "J" : gotoKey(card), run: () => focusCard(card) });
  list.push({ label: "Expand all health checks", tier: "view", run: () => {
    document.querySelectorAll("#checks .chk").forEach((el) => { el.classList.add("open"); el.querySelector("button").setAttribute("aria-expanded", "true"); });
    $("checks").querySelector("button")?.focus(); } });
  list.push({ label: "Show only warnings", tier: "view", run: () => {
    document.querySelectorAll("#checks .chk").forEach((el) => {
      const warn = el.querySelector(".lv").dataset.level === "warn";
      el.classList.toggle("open", warn); el.querySelector("button").setAttribute("aria-expanded", String(warn)); });
    focusCard("health"); } });
  const copy = (label, text) => list.push({ label, tier: "copy", run: async () => { await navigator.clipboard.writeText(text); toast(`Copied: ${text}`); } });
  copy("Copy parity check command", "./panel/run.sh --parity");
  copy("Copy monthly-check command", `./server/monthly-check.sh ${S?.config.ssh_host ?? "vpn"}`);
  copy("Copy speed test command", "networkQuality -c -M 40");
  list.push({ label: "Open AdGuard Home dashboard (http://10.8.0.1)", tier: "link", run: () => window.open("http://10.8.0.1/", "_blank", "noopener") });
  list.push({ label: "Reconnect live data", tier: "view", run: () => { disconnect(); connect(); toast("Reconnected"); } });
  if (S?.mode === "demo" && up) list.push({ label: "Demo: simulate tunnel down", tier: "demo", run: () => action("demo-tunnel-down") });
  if (S?.mode === "demo") list.push({ label: "Demo: toggle server warnings", tier: "demo", run: () => action("demo-warnings").then((r) => toast(r.detail)) });
  return list;
}

$("connect-btn").addEventListener("click", connectTunnel);
$("theme-btn").addEventListener("click", toggleTheme);
$("refresh-btn").addEventListener("click", refresh);
$("palette-btn").addEventListener("click", () => togglePalette(commands));
$("keys-btn").addEventListener("click", toggleKeys);
// Single-key shortcuts (keys.js has the table). "g" starts a chord: the next key picks a card.
let chord = 0;
const hint = document.querySelector(".hint"), hintText = hint.textContent;
function endChord() { chord = 0; hint.textContent = hintText; hint.classList.remove("chord"); }
document.addEventListener("keydown", (e) => {
  if (document.querySelector("dialog[open]")) return;          // a confirmation or the key list has the keyboard
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); togglePalette(commands); return; }
  if (paletteOpen() || keysOpen() || e.metaKey || e.ctrlKey || e.altKey || /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
  const k = e.key.toLowerCase();
  if (chord) {
    const go = Date.now() - chord < 1500 && GOTO[k];
    endChord();
    if (go) { e.preventDefault(); focusCard(go[0]); }
    return;
  }
  if (k === "g") { chord = Date.now(); hint.textContent = `G … ${Object.entries(GOTO).map(([x, [, n]]) => `${x.toUpperCase()} ${n}`).join(" · ")}`; hint.classList.add("chord"); setTimeout(() => { if (chord && Date.now() - chord >= 1500) endChord(); }, 1600); return; }
  if (e.key === "?") { e.preventDefault(); toggleKeys(); }
  else if (k === "t") toggleTheme();
  else if (k === "e") teach();
  else if (k === "r") refresh();
  else if (k === "j") focusCard("jobs");
  else if (e.key === "/") { e.preventDefault(); focusSearch(); }
});

// ---------- clock + hero ----------
function clock() {
  const d = new Date();
  $("clock").textContent = `${d.toISOString().slice(11, 19)} UTC · ${d.toLocaleTimeString("en-GB")} local`;
}
clock(); setInterval(clock, 1000);
startLink($("link"), () => ({
  up: !!S?.tunnel.connected && !offline,
  health: offline ? "idle" : S ? linkHealth(S) : "idle",
  down: S?.rate_mbps.down ?? 0, upl: S?.rate_mbps.up ?? 0,   // unknown rate = no packets
}));
initAdGuard();
initJobs();
initAlerts();
initTeach();
if (!document.hidden) connect();
