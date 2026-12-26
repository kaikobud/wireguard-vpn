// Tiny SVG sparkline. Gaps (null) break the line instead of drawing a fake zero.
export function spark(el, series, { min, max, h = 36, fill = false, alt = null } = {}) {
  const w = 200, pad = 2;
  const all = [...series, ...(alt || [])].filter((v) => v != null);
  const hi = max ?? Math.max(1, ...all), lo = min ?? Math.min(0, ...all);
  const n = Math.max(series.length, 2);
  const X = (i) => pad + (i * (w - 2 * pad)) / (n - 1);
  const Y = (v) => h - pad - ((Math.min(hi, Math.max(lo, v)) - lo) / (hi - lo || 1)) * (h - 2 * pad);
  const path = (s) => {
    let d = "", pen = false;
    s.forEach((v, i) => { if (v == null) { pen = false; return; } d += `${pen ? "L" : "M"}${X(i).toFixed(1)} ${Y(v).toFixed(1)} `; pen = true; });
    return d;
  };
  const d = path(series);
  let area = "";
  if (fill && d && series[0] != null && series[series.length - 1] != null)
    area = `<path class="spark-fill" d="${d}L${X(series.length - 1)} ${h} L${X(0)} ${h} Z"/>`;
  const altPath = alt ? `<path class="spark-line alt" d="${path(alt)}"/>` : "";
  el.innerHTML = `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" width="100%" height="${h}" aria-hidden="true">${area}${altPath}<path class="spark-line" d="${d}"/></svg>`;
}
