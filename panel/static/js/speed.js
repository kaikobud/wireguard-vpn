// Speed test card. The test itself is a job (Jobs card, log, audit); this card shows the
// result, how latency grows under load (bufferbloat), and the trend across runs.
import { tick, bytes, rel } from "./fmt.js";
import { spark } from "./spark.js";

const $ = (id) => document.getElementById(id);
const set = (id, t) => { $(id).textContent = t; };
const f1 = (v) => (v >= 100 ? v.toFixed(0) : v.toFixed(1));

/** Where the latency under load comes from. A fresh connection next to the load waits only in
 *  queues on the path; a request on a loaded connection also waits behind that connection's own
 *  buffered data. RPM blends both, so the split says which one made it low. */
function verdict(r) {
  if (r.path_ms == null || r.self_ms == null) {
    const x = r.loaded_ms / Math.max(1, r.idle_ms);
    return [x < 2 ? "ok" : "warn", `Latency under load ${r.loaded_ms.toFixed(0)} ms vs ${r.idle_ms.toFixed(0)} ms idle (×${x.toFixed(1)}). No breakdown for this run.`];
  }
  const idle = r.idle_tcp_ms ?? r.idle_ms, path = r.path_ms / Math.max(1, idle);
  const tail = r.path_p90_ms > 2 * idle ? `, with spikes to ${r.path_p90_ms.toFixed(0)} ms (p90)` : "";
  if (path < 1.5)
    return ["ok", `The path barely queues: a new connection takes ${r.path_ms.toFixed(0)} ms under load vs ${idle.toFixed(0)} idle${tail}. ` +
      `The low RPM comes from waiting inside the loaded connections (${r.self_ms.toFixed(0)} ms): buffers at the ends, not the network.`];
  if (path < 3)
    return ["warn", `Some queueing on the path: a new connection takes ×${path.toFixed(1)} longer under load (${r.path_ms.toFixed(0)} vs ${idle.toFixed(0)} ms)${tail}.`];
  return ["warn", `Bufferbloat on the path: a new connection waits ×${path.toFixed(1)} longer under load (${r.path_ms.toFixed(0)} vs ${idle.toFixed(0)} ms). ` +
    "A queue (Wi-Fi, router, ISP) holds packets instead of dropping them early."];
}

export function renderSpeed(s) {
  const sp = s.speedtest || { last: null, runs: [] };
  const run = s.jobs?.running?.kind === "speedtest" ? s.jobs.running : null;
  const card = $("speed-card");
  card.classList.toggle("measuring", !!run);
  $("sp-run").disabled = !!s.jobs?.running || !s.tunnel.connected;
  $("sp-run").textContent = run ? "Measuring…" : "Run test";

  if (run) {
    // While it runs, the big numbers are the Mac's live tunnel throughput: the test filling the link.
    tick($("sp-dn"), s.rate_mbps.down, f1);
    tick($("sp-up"), s.rate_mbps.up, f1);
    set("sp-when", `measuring · ${Math.max(0, Math.round(s.now - run.started))} s · live`);
    $("s-speed").dataset.level = "info";
    return;
  }
  const r = sp.last;
  if (!r) {
    set("sp-when", "never run");
    set("sp-verdict", "No result yet. A run takes 20-35 s and 140-240 MB.");
    $("s-speed").dataset.level = "";
    return;
  }
  tick($("sp-dn"), r.down_mbps, f1);
  tick($("sp-up"), r.up_mbps, f1);
  tick($("sp-rpm"), r.rpm, (v) => v.toFixed(0));
  set("sp-when", rel(r.at, s.now));
  // All bars on one scale, so the gaps are the story. Missing breakdown (older runs) = empty bars.
  const vals = [r.idle_tcp_ms ?? r.idle_ms, r.path_ms, r.self_ms];
  const max = Math.max(1, ...vals.filter((v) => v != null), r.path_p90_ms ?? 0);
  [["idle", vals[0]], ["path", vals[1]], ["self", vals[2]]].forEach(([k, v]) => {
    $(`sp-${k}-bar`).style.width = v == null ? "0" : `${(v / max) * 100}%`;
    set(`sp-${k}`, v == null ? "—" : `${v.toFixed(0)} ms`);
  });
  $("sp-path-p90").hidden = r.path_p90_ms == null;
  if (r.path_p90_ms != null) $("sp-path-p90").style.left = `${(r.path_p90_ms / max) * 100}%`;
  $("sp-lat").setAttribute("aria-label", `Latency: ${vals[0]?.toFixed(0)} ms idle, ${vals[1]?.toFixed(0) ?? "unknown"} ms for a new connection under load, ${vals[2]?.toFixed(0) ?? "unknown"} ms inside the loaded connections`);
  $("sp-rpm").title = `60000 / ${r.rpm.toFixed(0)} RPM = ${r.loaded_ms.toFixed(0)} ms: one blended latency-under-load number`;
  const [lv, text] = verdict(r);
  set("sp-verdict", text);
  $("sp-verdict").dataset.level = lv;
  const tunnel = r.interface.startsWith("utun");
  set("sp-via", `${r.interface}${tunnel ? " (tunnel)" : " ⚠ not the tunnel"} · ${r.endpoint}`);
  set("sp-bytes", `${bytes(r.bytes_used)} in ${r.seconds.toFixed(0)} s`);
  const runs = sp.runs;
  if (runs.length < 2) {
    set("sp-trend-l", "trend: appears after the second run");
    $("sp-trend").replaceChildren();
  } else {
    set("sp-trend-l", `download — / upload ┄ · last ${runs.length} runs · ${Math.min(...runs.map((x) => x.down_mbps)).toFixed(0)}–${Math.max(...runs.map((x) => x.down_mbps)).toFixed(0)} Mb/s down`);
    spark($("sp-trend"), runs.map((x) => x.down_mbps), { fill: true, alt: runs.map((x) => x.up_mbps), min: 0 });
  }
  $("s-speed").dataset.level = tunnel ? "ok" : "warn";      // bufferbloat is a fact about the path, not a fault
}
