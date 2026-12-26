// Formatting + number ticking. Numbers animate between values (motion that means "this changed"),
// unless the user asked for reduced motion.
const reduced = matchMedia("(prefers-reduced-motion: reduce)");

export const mbps = (v) => (v == null ? "—" : v >= 10 ? v.toFixed(0) : v >= 1 ? v.toFixed(1) : v.toFixed(2));
export function ago(sec) {
  if (sec == null) return "—";
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${String(sec % 60).padStart(2, "0")}s`;
  return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`;
}
export const hhmm = (iso) => (iso ? iso.slice(11, 16) : "—");

const running = new WeakMap();
/** Set el's text to `value` formatted by `f`, tweening from the previous numeric value. */
export function tick(el, value, f = String) {
  if (value == null || Number.isNaN(value)) { running.delete(el); el.textContent = "—"; el.dataset.v = ""; return; }
  const from = parseFloat(el.dataset.v);
  el.dataset.v = value;
  if (reduced.matches || Number.isNaN(from) || from === value) { el.textContent = f(value); return; }
  const t0 = performance.now(), dur = 350;
  running.set(el, t0);
  const step = (now) => {
    if (running.get(el) !== t0) return;      // a newer value took over
    const k = Math.min(1, (now - t0) / dur), e = 1 - (1 - k) ** 3;
    el.textContent = f(from + (value - from) * e);
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

// Bytes in decimal units (GB = 10^9), like the 1 TB allowance and wg-traffic-check: one unit system
// on the page, so "4.96 GB of 1000 GB" is a fair comparison.
export function bytes(n) {
  if (n == null) return "—";
  const u = ["B", "kB", "MB", "GB", "TB"];
  let i = 0, v = n;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${u[i]}`;
}
/** Duration in seconds -> "12 h 3 m", "4 d 2 h", "38 s". */
export function dur(s) {
  if (s == null) return "—";
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} m`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} m`;
  return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
}
/** Epoch relative to now: "3 m ago" / "in 4 m". */
export function rel(epoch, now) {
  if (!epoch) return "—";
  const d = now - epoch;
  return d >= 0 ? `${dur(d)} ago` : `in ${dur(-d)}`;
}
