// Healthchecks.io alert history (read-only key). Per check: status, last ping, a timeline of
// up/down over the history Healthchecks keeps (this month + the two before), and the outages.
// Check names come from an outside service: textContent only (h()).
import { h } from "./cards.js";
import { action } from "./api.js";
import { rel, dur } from "./fmt.js";
import { toast } from "./toast.js";

const $ = (id) => document.getElementById(id);
let A = null;

const STATUS = { up: ["ok", "up"], grace: ["warn", "late (grace)"], down: ["bad", "DOWN"], paused: ["", "paused"], new: ["", "new: no ping yet"] };
const when = (t) => new Date(t * 1000).toLocaleString("en-GB", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

function schedule(c) {
  const every = c.period_s ? `every ${dur(c.period_s)}` : c.schedule ? `cron ${c.schedule}` : "";
  return [every, c.grace_s ? `grace ${dur(c.grace_s)}` : ""].filter(Boolean).join(" · ");
}

/** Up/down strip from the first flip (or creation) to now. Outages get a minimum width so a 4-minute
 *  blip on a 90-day strip is still visible (its exact length is in the title and the list below). */
function timeline(c, now) {
  const start = c.history_from ?? now - 86400;
  const span = Math.max(3600, now - start);
  const pct = (t) => ((t - start) / span) * 100;
  // Positions go through el.style (CSSOM): the CSP (style-src 'self') blocks style="" attributes.
  const segs = c.outages.map((o) => {
    const el = h("i", { class: o.end ? "dn" : "dn now",
      title: `down ${when(o.start)} for ${dur(o.seconds)}${o.end ? "" : " (still down)"}` });
    el.style.left = `${pct(o.start).toFixed(3)}%`;
    el.style.width = `max(3px, ${((((o.end ?? now) - o.start) / span) * 100).toFixed(3)}%)`;
    return el;
  });
  return h("div", { class: "hc-tl", role: "img", "aria-label": `${c.name}: ${c.outages.length} outage(s) since ${when(start)}` }, ...segs);
}

function checkBlock(c, now) {
  const [lv, word] = STATUS[c.status] || ["", c.status];
  const outs = c.outages.slice(0, 3).map((o) =>
    h("li", {}, h("span", { class: "mono" }, when(o.start)), h("span", { class: o.end ? "" : "warn-t" }, o.end ? `down ${dur(o.seconds)}` : `down for ${dur(o.seconds)}, still down`)));
  return h("div", { class: "hc-check" },
    h("div", { class: "hc-head" },
      h("span", { class: "s", dataset: { level: lv } }),
      h("b", {}, c.name),
      h("span", { class: "chip mono", dataset: { level: lv } }, word),
      h("span", { class: "hc-meta mono" }, `last ping ${rel(c.last_ping, now)} · ${schedule(c)}`)),
    timeline(c, now),
    h("div", { class: "hc-x mono" }, h("span", {}, c.history_from ? `since ${when(c.history_from)}` : "no flips yet"),
      h("span", {}, `${c.down_30d} outage${c.down_30d === 1 ? "" : "s"} in 30 d${c.down_s_30d ? ` · ${dur(c.down_s_30d)} down` : ""}`), h("span", {}, "now")),
    outs.length ? h("ul", { class: "hc-outs" }, outs) : h("div", { class: "hc-none faint" }, "No outages in the history Healthchecks keeps."));
}

export function renderAlerts(s) {
  A = s.alerts;
  const a = A, card = $("hc-card");
  card.dataset.state = a.state;
  gate(a);
  if (a.checks) {
    $("hc-checks").replaceChildren(...a.checks.map((c) => checkBlock(c, s.now)));
    const bad = a.checks.filter((c) => c.status === "down" || c.status === "grace").length;
    $("hc-sum").textContent = `${a.checks.length} checks · ${bad ? `${bad} not up` : "all up"} · fetched ${rel(a.at, s.now)}`;
    $("s-alerts").dataset.level = a.checks.some((c) => c.status === "down") ? "bad" : bad || a.state !== "ok" ? "warn" : "ok";
  } else {
    $("hc-sum").textContent = "";
    $("s-alerts").dataset.level = ["no-key", "auth", "rw-key", "unreachable", "error"].includes(a.state) ? "warn" : "";
  }
  card.classList.toggle("stale", !!a.checks && a.state !== "ok");
}

function gate(a) {
  const g = $("hc-gate");
  const show = (t, p, cmd) => {
    g.hidden = false;
    $("hc-gate-t").textContent = t; $("hc-gate-p").textContent = p;
    $("hc-gate-cmd").textContent = cmd || ""; $("hc-gate-cmd").hidden = !cmd; $("hc-gate-copy").hidden = !cmd;
  };
  if (a.state === "no-key") show("Read-only API key needed",
    "Healthchecks.io → project → Settings → API Access → the read-only key. Store it in the Keychain (the command asks for it, so it stays out of shell history), then Retry.", a.setup_cmd);
  else if (a.state === "auth") show("Key rejected", `${a.detail}. Update the Keychain item with the project's read-only key, then Retry.`, a.setup_cmd);
  else if (a.state === "rw-key") show("That's the read-write key",
    "Its answers include the ping URLs, which would let anyone fake “all good” pings. The panel threw the answer away. Store the read-only key instead, then Retry.", a.setup_cmd);
  else if (!a.checks && (a.state === "unreachable" || a.state === "error")) show("Can't reach Healthchecks.io", `${a.detail}. Retrying in ${a.retry_in_s} s.`, "");
  else if (!a.checks && a.state === "pending") show("Loading…", "Asking Healthchecks.io for the checks and their history.", "");
  else g.hidden = true;
}

export async function retryAlerts() {
  try { await action("hc-retry"); toast("Healthchecks: trying the Keychain key again"); }
  catch (e) { toast(`Retry failed: ${e.message}`); }
}

export function alertCommands() {
  const list = [];
  if (A && ["no-key", "auth", "rw-key", "unreachable", "error"].includes(A.state))
    list.push({ label: "Healthchecks: retry key from Keychain", tier: "read", run: retryAlerts });
  list.push({ label: "Copy Healthchecks Keychain setup command", tier: "copy", run: async () => {
    await navigator.clipboard.writeText(A?.setup_cmd || ""); toast("Copied: paste it into Terminal"); } });
  list.push({ label: "Open Healthchecks.io in a new tab", tier: "link", run: () => window.open("https://healthchecks.io/projects/", "_blank", "noopener") });
  return list;
}

export function initAlerts() {
  $("hc-gate-retry").addEventListener("click", retryAlerts);
  $("hc-gate-copy").addEventListener("click", async () => {
    await navigator.clipboard.writeText(A?.setup_cmd || ""); toast("Copied: paste it into Terminal");
  });
}
