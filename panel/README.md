# vpnpanel: a local control panel for your WireGuard VPN

One page on your Mac that shows and manages the whole VPN from this guide: the tunnel, the server,
AdGuard Home, traffic, updates, backups, alerts and speed. It runs on `127.0.0.1` and only while you
want it to. It reaches the server only through `ssh vpn` and AdGuard Home's API at `http://10.8.0.1`,
both inside the WireGuard tunnel. **Nothing new listens on the server.**

**Setting it up, step by step:** [Part 9 of the guide](../docs/09-admin-panel.md). This file is the
reference: how it works, the security model, and where things are in the code. It makes the routine
in [Part 6.3](../docs/06-operations.md) faster; it doesn't replace it.

## Run it

```bash
./panel/run.sh            # live: talks to the server (the tunnel must be up, or use the Connect button)
./panel/run.sh --demo     # fake data from real captured fixtures: no SSH, no network
./panel/run.sh --test     # unit tests (parsers, security gate, jobs, ...)
./panel/run.sh --parity   # run monthly-check.sh and the panel's checks once, diff them
```

`run.sh` opens the browser with a one-time sign-in URL. Ctrl-C stops the panel; it also closes the
SSH master connection and logs out of AdGuard Home. Extra flags: `--port N`, `--no-browser`.

Needs Python ≥ 3.11 (`brew install python`, or set `PYTHON=/path/to/python3`). There's no venv and
nothing to `pip install`: the panel uses only the standard library (see "Why the standard library" below).

### Or as a menu-bar app

```bash
./panel/macapp/build.sh --install     # compile (swiftc, no Xcode project) and move to ~/Applications
open ~/Applications/"VPN Panel.app"   # add --args --demo for fake data
```

The app starts the same backend (`run.sh --managed`) and lives in the menu bar as a glyph of the
link whose shape and colour show the verdict. Its menu has the verdict, the link with RTT and packets,
the warnings (with the exact command as a tooltip), traffic, AdGuard, any running job, and actions:
Open Panel, Connect Tunnel, Pause AdGuard 10 min / Resume, Refresh Server Checks, Start at Login,
Open Backend Log, Quit (stops the backend). Setup walkthrough: [Part 9.10](../docs/09-admin-panel.md#910-optional-a-menu-bar-app).

### Settings

The defaults match the guide: tunnel `wg-vpn` in the WireGuard app, SSH alias `vpn`, server `10.8.0.1`.
If yours differ, create `panel/settings.json` (git-ignored). All keys are optional:

```json
{"tunnel": "wg-vpn", "ssh_host": "vpn", "here_label": "Home", "server_label": "Frankfurt", "server_public_ip": "203.0.113.10"}
```

`here_label` and `server_label` name the two ends of the link on the page. `server_public_ip` is shown
next to `10.8.0.1`. Without it, the panel shows the IP the server reports for itself.
Values are validated at start-up: a name that starts with `-` or contains spaces stops the panel
with an error instead of reaching an `ssh` or `scutil` command line.

### One-time setup (each step is optional: the card shows a "missing" state until it's done)

| What | Command (`-w` last = it asks for the secret, so it stays out of shell history) |
|---|---|
| AdGuard Home login | `security add-generic-password -U -s vpnpanel-adguard -a <AdGuard username> -l "vpnpanel: AdGuard Home 10.8.0.1" -w` |
| Healthchecks.io **read-only** API key | `security add-generic-password -U -s vpnpanel-healthchecks -a readonly -l "vpnpanel: Healthchecks.io read-only API key" -w` |

The server side is one file, `/usr/local/sbin/vpnpanel-agent` (source in [server/](server/)),
installed in [Part 9](../docs/09-admin-panel.md). `server/backup.sh` includes it when it's there.

## Using it

- **⌘K** opens the command palette. It lists every action, and typing any words finds them, in any order ("ag pause").
- **?** lists the shortcuts. **E** = teach me: it shows a one-line *why* under every card and wraps each
  command in full. **T** = theme, **R** = refresh, **/** = search the query log, **J** = jobs,
  **G then a letter** = jump to a card.
- Anything that changes something (a job, an AdGuard pause or block) has **no single-key
  shortcut**: use ⌘K or a button.

| Card | Shows | Comes from |
|---|---|---|
| Hero | Mac ⇄ server: RTT, live throughput (packets move with it), handshake age (colour) | Mac: `scutil`, `ping`, `netstat -ibn`; server: `wg show` via the agent |
| Health | `monthly-check.sh`, line for line (same order, wording, thresholds) | agent tiers + Mac facts → [monthly.py](vpnpanel/monthly.py) |
| Traffic, Services, Updates, Server, Security | vnStat month + projection, units/timers, apt + reboot, RAM/disk, fail2ban/keys/firewall | agent `status` / `slow` |
| AdGuard Home, Query log | blocked %, top domains, lists, pause 10 min, block/unblock with undo, searchable log | AdGuard HTTP API |
| Speed test | capacity, idle vs loaded latency, trend | `networkQuality -c` on the Mac (a job) |
| Alerts | both Healthchecks.io checks: status, last ping, up/down timeline, outages | Healthchecks.io API, read-only key |
| Jobs | monthly check, backup + prune, full-upgrade, reboot, AdGuard update, speed test | see "Action tiers" |

## Architecture

```
 browser tab ──SSE──▶ vpnpanel (Python, 127.0.0.1:8765) ──ssh vpn (one ControlMaster)──▶ vpnpanel-agent (read-only JSON)
      │  ▲              │   hub.py: polls only while a tab is visible           └─ jobs: systemd-run units, followed via journalctl
      │  └─ POST + token├── HTTP ──▶ AdGuard Home API  http://10.8.0.1 (inside the tunnel)
      └─ ⌘K, cards      ├── HTTPS ─▶ healthchecks.io/api/v3 (read-only key, every 5 min)
                        └── local ─▶ scutil, ping, netstat, networkQuality, backup.sh, monthly-check.sh
```

- **[commands.py](vpnpanel/commands.py)** is a registry, the only way anything runs: fixed, named commands.
  Callers pass a *name*, never a string, and nothing uses `shell=True`, so no input ever reaches a command line.
- **[hub.py](vpnpanel/hub.py)** collects and fans out one JSON snapshot to every tab over Server-Sent Events. It runs separate loops,
  so a slow call can't freeze a fast one: Mac facts every 2 s, agent `live` 10 s / `status` 60 s /
  `slow` 30 min, AdGuard 10 s, Healthchecks 5 min. When no tab is visible it doesn't poll at all.
  SSH failures back off (10 → 120 s).
- **Parsing happens on the Mac** ([parsers.py](vpnpanel/parsers.py), [serverfacts.py](vpnpanel/serverfacts.py), [adguard.py](vpnpanel/adguard.py),
  [healthchecks.py](vpnpanel/healthchecks.py), [speedtest.py](vpnpanel/speedtest.py)). Each is a pure function tested against real captures in
  [tests/fixtures/](tests/fixtures/). The root-owned agent only collects raw output and stays small.
- **[jobs.py](vpnpanel/jobs.py)** is the job runner: plan → confirm → run → verified result, one job at a time, and a live log
  over its own SSE stream that resumes after a reload (`Last-Event-ID`).
- **[sources.py](vpnpanel/sources.py)**: `LiveSource` runs the real commands; `DemoSource` replays the fixtures through the
  *same* parsers, so `--demo` exercises the whole pipeline. It can also simulate a tunnel drop, warnings,
  an upgrade, a reboot or a speed test.
- **Frontend** ([static/](static/)): plain HTML/CSS/ES modules, no build step, no CDN, no framework.
- **Menu-bar app** ([macapp/](macapp/)): Swift (AppKit + a SwiftUI header), no dependencies. It owns the backend
  process and polls `GET /api/glance` every 10 s: a ~1 KB view built by [glance.py](vpnpanel/glance.py) from the same
  snapshot, so the menu bar and the page can never disagree. **Two paces:** a visible tab gets the full pace
  above; the menu bar holds a 45 s *lease*, renewed by each glance, that runs the background pace (Mac facts
  10 s, `live` 60 s, `status` 5 min, `slow` 3 h, AdGuard 60 s, exit IP 30 min). A lease and not a subscription,
  because it ends by itself: a hung or sleeping app stops the polling without saying goodbye. The log shows
  each change (`[hub] pace: background`).

### Why the standard library

A local admin panel holds the keys to the server (your SSH key, the AdGuard login). With
`http.server` + `urllib` there's no third-party code in that process, nothing to pin or audit,
and no wheel to break on a new Python. The cost is a bit more code in [server.py](vpnpanel/server.py), where every
security decision is in plain sight.

## Security model

The panel effectively **is root on the server**, so it's built like one:

| Threat | Defence |
|---|---|
| Another machine on the network | Binds to `127.0.0.1` only |
| **CSRF**: any website you visit can make your browser send requests to `localhost` | Random token per launch: `/?t=` is swapped for an `HttpOnly`, `SameSite=Strict` cookie. Every POST also needs the `X-Panel-Token` header and a JSON body; cross-site pages can't set either without a CORS preflight, and preflights get 405. `Sec-Fetch-Site` and `Origin` are checked too |
| **DNS rebinding**: a site points its own hostname at 127.0.0.1 to get around the same-origin policy | The `Host` header must be exactly `127.0.0.1:<port>` or `localhost:<port>`, otherwise 421 |
| Injection via data (domains, journal lines, check names) | No shell anywhere; fixed command registry; strict hostname check before a domain becomes an AdGuard rule; the page inserts outside data with `textContent`; strict CSP (`default-src 'none'`, no inline scripts or styles), no framing |
| Secrets leaking | The agent never runs `wg show dump` and never sends keys or ping URLs. Job output is masked again on the Mac. AdGuard and Healthchecks secrets are read from the Keychain only when needed and never logged or sent to the browser. A **read-write** Healthchecks key is refused (its answers contain ping URLs) |
| Locking yourself out | AdGuard and Healthchecks stop calling after a rejected login or key until you press Retry (5 bad AdGuard logins = 15 min lockout). No firewall editing in the panel at all |
| A risky action by accident | Action tiers (below); dialogs name the action on the button, Cancel has focus, and a plan is single-use and expires after 2 min |
| Forgetting what happened | `audit.log` (mode 600): time, action, result. No output, no secrets |

**The menu-bar app** passes the same gate (cookie on every GET; token header, Origin and JSON on every
POST; it adds `X-Panel-Client: menubar` so its actions show as "(menu bar)" in `audit.log`). The app
generates the token (256 bits, `SecRandomCopyBytes`) and writes it to the backend's **stdin**: not
argv or environment variables (`ps` shows both), not a file. The pipe stays open as a **lifeline**:
when the app quits *or crashes*, the kernel closes it, the backend reads EOF and stops, so no orphan
keeps the port and the SSH master. The backend gets a minimal environment (`PATH`, `HOME`, `USER`,
`LOGNAME`, `TMPDIR`, `SSH_AUTH_SOCK`, `LANG`), its output goes to `.run/menubar.log` (600), and its
URLSession has no cookie store, no cache and no proxy. Only one instance runs at a time.

A separate SSH key restricted to the agent (`command=` in `authorized_keys`) was considered and
**declined**. It would only protect against bugs in the panel, not against malware on the Mac,
which could use your main key anyway.

### Action tiers

| Tier | Examples | What happens |
|---|---|---|
| read | refresh, monthly check, speed test, retry a login | runs right away |
| safe | AdGuard pause 10 min, block/unblock a domain, connect the tunnel | one click; the AdGuard changes get an **undo** for 10 min |
| risky | backup + prune, full-upgrade, reboot, AdGuard update | confirmation listing the exact commands, a live log, and a **verified** result (new boot ID, version, backup contents) |

Every server command runs as root through `sudo -n sh -c '<fixed command>'` (a no-op when you log in as
root; `-n` makes a sudo password prompt fail fast instead of hanging). Server jobs run as `systemd-run --collect` units, so they finish even if SSH (which runs through the
tunnel) drops. The panel follows `journalctl -u <unit> -f -o json` and reads systemd's own
success/failure message at the end.

## Files

| Path | What |
|---|---|
| `vpnpanel/` | the app (`python3 -m vpnpanel`) |
| `static/` | the page: `index.html`, `css/app.css`, `js/*.js` |
| `server/vpnpanel-agent` | source of the read-only agent installed on the server |
| `tests/` | unit tests + `fixtures/` (real captures, private data masked) + capture scripts |
| `settings.json` | optional local settings (gitignored), see "Settings" |
| `audit.log` | local audit trail (gitignored, mode 600) |
| `speedtests.jsonl` | speed test history, numbers only (gitignored, mode 600) |
| `macapp/` | the menu-bar app: `Sources/*.swift`, `build.sh` (output in `macapp/build.noindex/`, gitignored; `--install` moves it to `~/Applications`) |
| `.run/` | SSH control socket, `menubar.log` (mode 700) |

### Adding something

1. A new command goes into the registry in `commands.py` (name → fixed argv/remote string + timeout).
2. Capture its real output into `tests/fixtures/` (masking anything private) and write a pure parser with tests.
3. Add the `_cmd_<name>` / `_stream_<name>` playback to `DemoSource`, so `--demo` keeps working.
4. Render it in a card, add a ⌘K entry, and add a teach-me line in `static/js/teach.js`.

## Troubleshooting

| Symptom | Look at |
|---|---|
| "Port 8765 is in use" | the panel is already running (terminal or the menu-bar app; only one at a time, they share the SSH socket): `lsof -nP -iTCP:8765 -sTCP:LISTEN` |
| Menu bar says "Panel stopped" | **Open Backend Log** in its menu (`panel/.run/menubar.log`); fix, then **Restart Backend** |
| A tab keeps logging `GET /api/stream -> 401` | a tab from an earlier launch with an old cookie: close it and use **Open Panel** |
| "Not signed in to this panel launch" | the panel restarted and the old cookie is from the previous launch: run `./panel/run.sh` again |
| Every server card "stale", SSH failed | is the tunnel up? `ssh vpn true` in a terminal; the panel retries with backoff |
| AdGuard/Alerts card asks for a login or key | run the Keychain command it shows, then Retry |
| Health list differs from the script | `./panel/run.sh --parity`; if `monthly-check.sh` changed, update `vpnpanel/monthly.py` |
| Speed test fails with a timeout | `networkQuality` can hang without output when it can't start: try it in a terminal |

## License

MIT, like the rest of the repository: see [LICENSE](../LICENSE).
