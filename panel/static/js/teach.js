// "Teach me" mode. Every card already shows the command behind it; teach mode adds one line
// on *why* that check exists, and lets the command wrap instead of being cut off. Off by default (a
// console should be quiet), remembered in localStorage.
const WHY = {
  throughput: "Read from the Mac's own utun byte counters every 2 s: live speed with zero load on the 1-vCPU server.",
  rtt: "Mostly the distance between you and the server (light in fibre: ~1 ms per 100 km, there and back); a jump with the tunnel up points at Wi-Fi or the ISP path, not WireGuard.",
  wireguard: "While traffic flows WireGuard re-handshakes every 2 min and drops a session older than 3 min, so an old handshake means packets aren't arriving.",
  exit: "Proves the full tunnel: websites should see the server's IP. The server asks ifconfig.me too, so a changed server IP can't fool the check.",
  health: "The same checks, wording and thresholds as monthly-check.sh, so the panel and the script can't disagree about what healthy means (./panel/run.sh --parity).",
  traffic: "Most plans include a monthly allowance (set in wg-monitor.env); vnStat counts eth0 in + out like the hourly alert does, so the projection errs early, never late.",
  services: "systemd is the source of truth for what runs; the timers prove the monitoring itself still fires (a dead watchdog is silent).",
  updates: "unattended-upgrades installs only the -security pocket; other fixes and kernel reboots are the monthly full-upgrade's job.",
  server: "1 GB RAM and 1 vCPU: free memory and failed units are what nothing else alerts on.",
  security: "SSH answers only on wg0, so fail2ban bans are just noise; a second authorized key would be the real alarm.",
  tunnel: "macOS owns the tunnel (a network service, hence scutil). With it down, the server is unreachable by design: SSH only listens inside it.",
  backup: "Every config needed to rebuild the server, age-encrypted. It's useless without the age key, so both are checked.",
  adguard: "Filtering at DNS covers every app on the Mac, and the lookups leave the server over DoH instead of plain DNS at my ISP.",
  querylog: "What the Mac actually looked up. AdGuard keeps 7 days on the server; the panel only displays it and never stores it.",
  speed: "Capacity is what a download gets; responsiveness is what a call feels during it. A new connection only waits in path queues, a loaded one also behind its own buffers.",
  alerts: "An outside watchdog: a dead server can't email me, so Healthchecks.io notices the missing pings instead. Read-only key: it never sees the ping URLs.",
  jobs: "Long jobs run as systemd units on the server, so they finish even if SSH (which runs through the tunnel) drops halfway.",
};

const KEY = "vpnpanel-teach";

export function initTeach() {
  for (const [card, why] of Object.entries(WHY)) {
    const cmd = document.querySelector(`[data-card="${card}"] > .cmd`);
    if (!cmd || cmd.nextElementSibling?.classList.contains("why")) continue;
    const el = document.createElement("div");
    el.className = "why";
    el.textContent = why;
    cmd.after(el);
  }
  let on = false;
  try { on = localStorage.getItem(KEY) === "1"; } catch {}
  apply(on);
  document.getElementById("teach-btn").addEventListener("click", toggleTeach);
}

function apply(on) {
  document.body.classList.toggle("teach", on);
  document.getElementById("teach-btn").setAttribute("aria-pressed", String(on));
}

export function toggleTeach() {
  const on = !document.body.classList.contains("teach");
  apply(on);
  try { localStorage.setItem(KEY, on ? "1" : "0"); } catch {}
  return on;
}
