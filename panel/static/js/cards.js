// Cards: the server as the agent reports it, and the monthly-check health list.
// Everything from the server goes in with textContent (via h()), never innerHTML: a unit name or a
// journal line can't inject markup into the panel.
import { tick, bytes, dur, rel, ago } from "./fmt.js";

const $ = (id) => document.getElementById(id);

/** Tiny DOM builder: h("li", {class: "x"}, "text", childNode). Strings become text nodes. */
export function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c.nodeType ? c : String(c));
  return el;
}
const set = (id, text) => { $(id).textContent = text; };
const dot = (id, level) => { $(id).dataset.level = level ?? ""; };

/** A card's dot = the worst health line that points at it (warn > ok); null if none. */
export function cardLevel(s, card) {
  const lv = s.checks.filter((c) => c.card === card).map((c) => c.level);
  return lv.includes("warn") ? "warn" : lv.includes("ok") || lv.includes("info") ? "ok" : null;
}

/** Mark cards whose data is older than 2.5 intervals or comes from a failed SSH: dimmed + "stale". */
function staleness(s) {
  const iv = { live: 10, status: 60 };
  for (const el of document.querySelectorAll("[data-tier]")) {
    const t = el.dataset.tier, at = s.server.at[t];
    const stale = !!at && (s.ssh.ok === false || !s.tunnel.connected || s.now - at > iv[t] * 2.5);
    el.classList.toggle("stale", stale);
    el.title = stale ? `stale: last good data at ${new Date(at * 1000).toLocaleTimeString("en-GB")}` : "";
  }
}

export function renderServer(s, linkLevel) {
  staleness(s);
  renderWireGuard(s, linkLevel);
  const st = s.server.status, sl = s.server.slow, lv = s.server.live;
  if (st) { renderTraffic(s, st); renderServices(s, st); renderSecurity(s, st); }
  renderUpdates(s, st, sl);
  renderServerCard(s, st, lv, sl);
  for (const c of ["traffic", "services", "updates", "server", "security"]) dot(`s-${c}`, st ? cardLevel(s, c) : null);
  renderChecks(s);
}

function renderWireGuard(s, linkLevel) {
  const p = s.server.live?.peers?.[0];
  set("c-hs", ago(s.handshake.age_s));
  set("wg-peer", p ? `peer ${p.name}` : "peer");
  set("wg-ep", p?.endpoint ?? "—");
  // The server's tx is what the Mac downloaded through the tunnel, rx what it uploaded.
  set("wg-tr", p ? `${bytes(p.tx)} ↓ · ${bytes(p.rx)} ↑` : "—");
  const st = s.server.status;
  const allowed = st ? Object.values(st.peers_conf.allowed)[0] : null;
  set("wg-cfg", st ? `${allowed ?? "—"} · ${st.listen_port}/udp` : "—");
  set("c-ssh", s.ssh.ok === true ? (s.ssh.busy ? "ok · refreshing…" : "ok")
    : s.ssh.ok === false ? `failed, retry in ${s.ssh.retry_in_s}s` : s.tunnel.connected ? "…" : "skipped (tunnel down)");
  const w = cardLevel(s, "wireguard");
  dot("s-wireguard", w === "warn" ? "warn" : { ok: "ok", warn: "warn", bad: "bad", idle: null }[linkLevel]);
}

function renderTraffic(s, st) {
  const t = st.traffic;
  if (!t) return;
  const month = new Date(s.now * 1000).toLocaleString("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });
  set("t-month", month);
  set("t-count", t.count === "both" ? "in + out, like the alert" : "out only, like the alert");
  set("t-used", bytes(t.used));
  set("t-of", t.cap_bytes ? `of ${bytes(t.cap_bytes)}` : "no allowance set");
  const pct = t.cap_bytes ? (t.used / t.cap_bytes) * 100 : null;
  tick($("t-pct"), pct, (v) => `${v < 10 ? v.toFixed(1) : v.toFixed(0)}%`);
  const projPct = t.cap_bytes ? Math.min(100, (t.projected / t.cap_bytes) * 100) : 0;
  $("t-fill").style.width = `${Math.min(100, pct ?? 0)}%`;
  $("t-proj").style.width = `${projPct}%`;
  $("t-warn").style.left = `${t.warn_pct ?? 80}%`;
  $("t-now").style.left = `${t.month_frac * 100}%`;
  const over = t.warn_pct && projPct >= t.warn_pct;
  $("t-bar").classList.toggle("over", !!over);
  $("t-bar").setAttribute("aria-label", `${bytes(t.used)} used of ${bytes(t.cap_bytes)}, projected ${bytes(t.projected)} by month end`);
  set("t-projtxt", `→ ${bytes(t.projected)} by month end (from ${t.basis_days} day${t.basis_days === 1 ? "" : "s"} of data)`);
  set("t-warntxt", t.warn_pct ? `alert at ${t.warn_pct}%` : "");
  // daily bars
  const box = $("t-days"), max = Math.max(1, ...t.days.filter((v) => v != null));
  if (box.children.length !== t.days.length) box.replaceChildren(...t.days.map(() => h("i")));
  t.days.forEach((v, i) => {
    const el = box.children[i];
    el.style.height = v == null ? "0" : `${Math.max(4, (v / max) * 100)}%`;
    el.className = i + 1 === t.today ? "today" : i + 1 > t.today ? "future" : "";
    el.title = v == null ? "" : `day ${i + 1}: ${bytes(v)}`;
  });
  set("t-io", `${bytes(t.rx)} in · ${bytes(t.tx)} out`);
  set("t-wg", st.wg0_month ? `${bytes(st.wg0_month.rx)} in · ${bytes(st.wg0_month.tx)} out` : "—");
}

function unitState(u, now) {
  if (u.load === "not-found") return { level: "info", text: "not installed" };
  if (u.id.endsWith(".timer")) {
    const ok = u.active === "active" && (u.result === "success" || u.result == null);
    const res = u.result == null ? "ran" : u.result === "success" ? "✓" : `✗ ${u.result}`;
    // Compact: "✓ 4 m ago · next 53 s" (a timer's next run is always in the future)
    return { level: ok ? "ok" : "warn", text: `${res} ${rel(u.last, now)} · next ${u.next ? dur(u.next - now) : "—"}` };
  }
  return { level: u.active === "active" ? "ok" : "warn", text: `${u.active} · ${u.sub}` };
}

function renderServices(s, st) {
  $("svc").replaceChildren(...st.services.map((u) => {
    const { level, text } = unitState(u, s.now);
    return h("li", { title: u.id }, h("span", { class: "s", dataset: { level } }), h("span", { class: "u-l" }, u.label), h("span", { class: "u-r mono" }, text));
  }));
}

function renderUpdates(s, st, sl) {
  if (sl) {
    tick($("u-n"), sl.updates.total, (v) => v.toFixed(0));
    set("u-unit", sl.updates.total === 1 ? "update pending" : "updates pending");
    set("u-sec", sl.updates.security ? `${sl.updates.security} waiting ⚠` : "none waiting");
    set("u-uu", rel(sl.uu_last, s.now));
    $("u-pkgs").replaceChildren(...sl.updates.pkgs.slice(0, 4).map((p) =>
      h("li", { class: p.suite.includes("security") ? "sec" : "" }, h("b", {}, p.name), h("span", {}, p.suite.replace(/^noble-?/, "") || "release"))));
  }
  if (st) {
    set("u-reboot", st.reboot.required ? `pending (${st.reboot.pkgs.join(", ")})` : "not needed");
    const k = st.kernel;
    set("u-kernel", k.running === k.newest ? `${k.running} ✓` : `${k.running} → ${k.newest}`);
  }
}

function renderServerCard(s, st, lv, sl) {
  if (st) {
    set("sv-host", st.host ?? "—");
    const d = st.disk;
    if (d) { $("sv-disk").style.width = `${d.pct}%`; set("sv-disk-t", `${d.pct}% of ${bytes(d.size)}`); $("sv-disk").parentElement.classList.toggle("warn", d.pct >= 80); }
    const j = sl?.journal.count;
    set("sv-err", `${st.failed.length} · ${j ?? "…"}`);
  }
  if (lv) {
    set("sv-up", dur(lv.uptime_s));
    if (lv.mem_kb) {
      const used = lv.mem_kb.total - lv.mem_kb.avail;
      $("sv-ram").style.width = `${(used / lv.mem_kb.total) * 100}%`;
      set("sv-ram-t", `${Math.round(lv.mem_kb.avail / 1024)} MB free`);
    }
    set("sv-load", lv.load ? lv.load.map((v) => v.toFixed(2)).join(" / ") : "—");
  }
}

function renderSecurity(s, st) {
  const f = st.fail2ban;
  tick($("sc-ban"), f?.current ?? null, (v) => v.toFixed(0));
  set("sc-tot", f ? `${f.total} · ${f.failed_now} failing now` : "not installed");
  set("sc-keys", st.ssh_keys);
  const lvl = (id) => s.checks.find((c) => c.id === id)?.level;
  const mark = (id) => (lvl(id) === "ok" ? "✓" : lvl(id) === "warn" ? "✗" : "–");
  set("sc-wg", `wg0 only ${mark("ssh_wg_only")} ${mark("agh_wg_only")}`);
  set("sc-fw", `${st.masquerade} ${mark("masq")} · ends REJECT ${mark("input_final")}`);
  dot("s-security", cardLevel(s, "security"));
}

// ---------- health list ----------
const prevLevels = new Map();
const LV = { ok: "OK", warn: "WARN", info: "INFO", pending: "…" };

function extra(s, c) {
  // A few lines get their evidence inline, so the drill-down answers "which ones?".
  const sl = s.server.slow;
  if (c.id === "journal" && sl?.journal.tail.length) return h("pre", {}, sl.journal.tail.join("\n"));
  if ((c.id === "updates_total" || c.id === "security_updates") && sl?.updates.pkgs.length)
    return h("pre", {}, sl.updates.pkgs.map((p) => `${p.name}  ${p.suite}  ${p.version}`).join("\n"));
  return null;
}

export function renderChecks(s) {
  const box = $("checks");
  const open = new Set([...box.querySelectorAll(".chk.open")].map((el) => el.dataset.id));
  const tierAge = (t) => (t === "mac" ? "Mac, live" : s.server.at[t] ? `${t} tier · ${rel(s.server.at[t], s.now)}` : `${t} tier`);
  const groups = [["server", s.header.replace(/^== Server: /, "")], ["mac", "this Mac"]];
  const nodes = [];
  for (const [sec, title] of groups) {
    const items = s.checks.filter((c) => c.section === sec);
    if (!items.length) continue;
    nodes.push(h("div", { class: "grp mono" }, sec === "server" ? "SERVER " : "MAC ", h("span", {}, title)));
    for (const c of items) {
      const isOpen = open.has(c.id);
      // Flash only changes that matter (into or out of WARN), not pending -> OK at start-up.
      const was = prevLevels.get(c.id);
      const changed = was !== undefined && was !== c.level && (was === "warn" || c.level === "warn");
      prevLevels.set(c.id, c.level);
      const btn = h("button", { "aria-expanded": String(isOpen) },
        h("span", { class: "lv", dataset: { level: c.level } }, LV[c.level]), h("span", { class: "lab" }, c.text));
      const more = h("div", { class: "more" },
        h("div", { class: "full" }, c.text), h("code", {}, c.cmd), extra(s, c),
        h("div", { class: "meta" }, tierAge(c.tier),
          c.card ? h("button", { class: "link", onclick: () => focusCard(c.card) }, `→ ${c.card} card`) : null));
      const item = h("div", { class: `chk${isOpen ? " open" : ""}${changed ? " flash" : ""}`, role: "listitem", dataset: { id: c.id } }, btn, more);
      btn.addEventListener("click", () => { const o = item.classList.toggle("open"); btn.setAttribute("aria-expanded", String(o)); });
      nodes.push(item);
    }
  }
  box.replaceChildren(...nodes);
  const sm = s.summary;
  set("h-sum", `${sm.ok} ok · ${sm.warn} warn · ${sm.info} info${sm.pending ? ` · ${sm.pending} pending` : ""}`);
  const at = s.server.at, nx = s.server.next;
  set("h-asof", at.status ? `status ${rel(at.status, s.now)} (next ${nx.status}s) · slow ${rel(at.slow, s.now)} · agent ${s.server.took_ms.status ?? "–"} ms / ${s.server.took_ms.slow ?? "–"} ms` : "waiting for the first server check…");
  $("refresh-btn").classList.toggle("busy", !!s.ssh.busy);
  $("refresh-btn").disabled = !s.tunnel.connected;
  dot("s-health", s.summary.warn ? "warn" : "ok");
}

export function focusCard(card) {
  const el = document.querySelector(`[data-card="${card}"]`);
  if (!el) return;
  el.scrollIntoView({ block: "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  el.focus({ preventScroll: true });
  el.classList.remove("jump"); void el.offsetWidth; el.classList.add("jump");
}
