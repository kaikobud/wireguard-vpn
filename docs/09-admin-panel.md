# Part 9: A control panel on your Mac (optional)

[← Part 8](08-adguard-home.md) · [Home](../README.md)

**What you'll do:** run a local web panel that shows the whole VPN on one page and runs the routine jobs from Part 6 with a click: the tunnel, the server's health, traffic, updates, backups, AdGuard Home, Healthchecks.io alerts and a speed test. It runs on your Mac, only while you want it to, and talks to the server only through `ssh vpn`. Nothing new listens on the server. You'll try it with fake data first, then install one small read-only script on the server and point the panel at it.

**Time:** 20–30 minutes.

**You need:** the server from [Part 6](06-operations.md), with `ssh vpn` working while the tunnel is on, and backups set up (6.1). [Part 8](08-adguard-home.md) and the Healthchecks.io checks (6.2) are optional: the panel shows a "not set up" state for what's missing. On the Mac: this repository cloned, and Python 3.11 or newer. The Python that comes with macOS is older (3.9 on the reference Mac), so install a current one with `brew install python`. The panel uses only Python's standard library: there's nothing to `pip install`.

![The panel in demo mode: the link from the Mac to the server with its round-trip time, the health list from monthly-check.sh, and cards for WireGuard, traffic, services, updates, the server, security, the tunnel and backups](images/panel-demo.png)

## Contents

- [9.1 What it is, and why it runs on your Mac](#91-what-it-is-and-why-it-runs-on-your-mac)
- [9.2 How it works](#92-how-it-works)
- [9.3 The security model](#93-the-security-model)
- [9.4 Try it with fake data](#94-try-it-with-fake-data)
- [9.5 Install the agent on the server](#95-install-the-agent-on-the-server)
- [9.6 If your names differ from the guide's](#96-if-your-names-differ-from-the-guides)
- [9.7 Optional: AdGuard Home and Healthchecks.io logins](#97-optional-adguard-home-and-healthchecksio-logins)
- [9.8 Start it for real](#98-start-it-for-real)
- [9.9 What the buttons do on the server](#99-what-the-buttons-do-on-the-server)
- [9.10 Optional: a menu-bar app](#910-optional-a-menu-bar-app)
- [9.11 Updates, backups, troubleshooting, uninstall](#911-updates-backups-troubleshooting-uninstall)
- [Checkpoint](#checkpoint)

---

## 9.1 What it is, and why it runs on your Mac

The usual way to give a server a dashboard is to run a web app **on the server**. Here that would be a bad trade. A panel that can upgrade packages and reboot the machine is effectively root. Running it on the server adds a new listening service, a login page, its own updates and a new way in, all to save you a few `ssh` commands.

The panel in this repository turns that around:

- It's a small Python web app that runs **on your Mac**, bound to `127.0.0.1`, started when you want it (`./panel/run.sh`) and stopped with Ctrl-C.
- It reaches the server **only through `ssh vpn`**, which already works only through the tunnel (5.2), and AdGuard Home **only through its API on `10.8.0.1`**, which is also tunnel-only (8.8).
- **Your SSH key is the authentication.** There's no new port, no firewall change, no extra login on the server.

On the server it adds exactly one file: `/usr/local/sbin/vpnpanel-agent`, a read-only script that prints facts as JSON (9.5).

It speeds up the routine from [Part 6.3](06-operations.md#63-maintenance-routine) but doesn't replace your judgement: every card shows the exact command behind it, and the health list is word for word what `./server/monthly-check.sh` prints.

## 9.2 How it works

```
 browser tab ──SSE──► vpnpanel (Python, 127.0.0.1:8765) ──ssh vpn (one shared connection)──► vpnpanel-agent (read-only JSON)
                        │                                                              └─ jobs: systemd-run units, followed with journalctl
                        ├── HTTP ──► AdGuard Home API  http://10.8.0.1 (inside the tunnel)
                        ├── HTTPS ─► healthchecks.io API (read-only key, every 5 min)
                        └── local ─► scutil, ping, netstat, networkQuality, server/backup.sh, server/monthly-check.sh
```

- **Live updates** go to the browser as one JSON snapshot over Server-Sent Events: a plain HTTP response that stays open and receives a message whenever something changes. It's simpler than WebSockets, because data only flows one way.
- **Polling has a budget**, because the server has one small CPU. Mac-side facts (tunnel state, round-trip time, throughput from the Mac's own interface counters) refresh every 2 s and cost the server nothing. The agent's `live` tier (handshakes, transfer, load) runs every 10 s, `status` (units, firewall, disk, vnStat, fail2ban) every 60 s and `slow` (apt, journal, test DNS queries) every 30 minutes. **When no panel tab is visible, nothing polls.** When SSH fails, the panel backs off from 10 s to 2 minutes.
- **One SSH connection** is reused for every command (OpenSSH's `ControlMaster`). That's faster than a new handshake each time, and it doesn't fill the server's auth log.
- **Parsing happens on the Mac.** The agent only collects raw command output; the Mac parses and judges it with code that's unit-tested against real captured output. The root-owned part stays small and rarely needs to change.

The code is laid out in [panel/README.md](../panel/README.md), which also explains each module.

## 9.3 The security model

A local web app that can reboot your server deserves the same care as the server. These are the threats and the defences:

| Threat | Defence |
|---|---|
| Another device on your Wi-Fi opens the panel | It listens on `127.0.0.1` only, never `0.0.0.0` |
| **CSRF:** any website you visit can make your browser send requests to `localhost` | A random token per launch. `run.sh` opens `/?t=<token>` once; the panel swaps it for an `HttpOnly`, `SameSite=Strict` cookie. Every change also needs an `X-Panel-Token` header and a JSON body, which a foreign page can't send without a CORS preflight, and preflights are refused. `Origin` and `Sec-Fetch-Site` are checked too |
| **DNS rebinding:** a website points its own hostname at `127.0.0.1`, so your browser treats the panel as "same origin" with that site | The `Host` header must be exactly `127.0.0.1:<port>` or `localhost:<port>`, otherwise the request gets `421` |
| Injection through data (a domain name, a journal line) | No shell on the Mac side. Every command comes from a fixed registry in [commands.py](../panel/vpnpanel/commands.py) and is called by name. Domains pass a strict hostname check before they become AdGuard rules. The page inserts outside data as text, never as HTML, under a strict Content Security Policy |
| Secrets leaking | The agent never runs `wg show wg0 dump` (it prints private keys) and never sends key or ping-URL lines. The AdGuard password and the Healthchecks key live in the macOS **Keychain**, are read only when needed, and never reach a file, a log or the browser |
| A risky action by accident | Action tiers (9.9): risky jobs show a confirmation that lists the exact commands, and the confirm button names the action ("Reboot the server", never "OK") |
| Locking yourself out | No firewall or WireGuard editing in the panel at all. You do those by hand with the safe procedure from [5.2](05-hardening.md#step-3-change-the-firewall-safely) |
| Forgetting what happened | `panel/audit.log` (mode 600): time, action, result, no output and no secrets |

**One trade-off to know about:** the panel uses your normal SSH key through the `vpn` alias. A second key, restricted in `authorized_keys` to run only the agent (`command="…",restrict`), would limit the damage of a bug in the panel. It wouldn't help against malware on your Mac, which could use your main key anyway. So the reference setup doesn't use one. If you add one, `monthly-check.sh` will report two authorized keys, by design.

## 9.4 Try it with fake data

Demo mode replays captured server output through the same code as the real panel, with no SSH and no network. It's the quickest way to see what you're building:

```bash
./panel/run.sh --demo
```

**[mac]** From the repository folder. Starts the panel with fake data and opens it in your browser. Press **⌘K** for every action, **?** for the keyboard shortcuts, **E** for "teach me" (a one-line *why* under every card). In the ⌘K list, *Demo: simulate tunnel down* shows the disconnected state, and the jobs (upgrade, reboot) play out a whole run. Stop it with Ctrl-C.

```bash
./panel/run.sh --test
```

**[mac]** Runs the unit tests: the parsers against real captures, each security check with attack-shaped requests, and the job runner. Ends with `OK` (270 tests at the time of writing).

## 9.5 Install the agent on the server

The agent is one Python file using only the standard library. It runs fixed, read-only commands (`wg show`, `systemctl show`, `iptables -S`, `vnstat --json`, `apt list --upgradable`, …) and prints one JSON object. Read it first, it's short: [panel/server/vpnpanel-agent](../panel/server/vpnpanel-agent). What it deliberately doesn't do: write anything, call `wg show wg0 dump`, or send the private-key, preshared-key or Healthchecks lines from your config files.

```bash
scp panel/server/vpnpanel-agent vpn:/tmp/vpnpanel-agent
```

**[mac, tunnel on]** Copies the agent to the server's `/tmp`.

```bash
ssh vpn 'sudo install -o root -g root -m 750 /tmp/vpnpanel-agent /usr/local/sbin/vpnpanel-agent && rm /tmp/vpnpanel-agent'
```

**[mac, tunnel on]** Installs it owned by root, executable only by root (`750`), so no other account can run or change it. `install` copies and sets the owner and mode in one step.

```bash
ssh vpn 'sudo /usr/local/sbin/vpnpanel-agent live' | head -c 300; echo
```

**[mac, tunnel on]** Runs the cheapest tier once. Good: a line starting with `{"agent":1,"tier":"live",` followed by your peer's public key and handshake time. A `usage:` message means the tier name is wrong; `sudo: a password is required` means your user needs passwordless sudo (see below).

```bash
shasum -a 256 panel/server/vpnpanel-agent; ssh vpn 'sudo sha256sum /usr/local/sbin/vpnpanel-agent'
```

**[mac, tunnel on]** Proves the installed file is the one you read. The two hashes must match.

**How the panel runs it:** as `ssh vpn "sudo -n sh -c '/usr/local/sbin/vpnpanel-agent live'"`. If you log in as root, `sudo` changes nothing. If you log in as a user, it needs **passwordless sudo**, which is what most cloud images give their default user. `-n` makes sudo fail at once instead of waiting for a password nobody can type. *Not tested on the reference setup, which logs in as root.*

**Back it up:** [server/backup.sh](../server/backup.sh) already includes `/usr/local/sbin/vpnpanel-agent` when it exists. Take a new backup now (`./server/backup.sh vpn`, see 6.1).

## 9.6 If your names differ from the guide's

The panel's defaults are the guide's names: the tunnel is called `wg-vpn` in the WireGuard app (Part 3), the SSH alias is `vpn` (2.4), and the server's tunnel address is `10.8.0.1`. If you used other names, create `panel/settings.json`. It's git-ignored, and every key is optional:

```json
{"tunnel": "wg-vpn", "ssh_host": "vpn", "here_label": "Home", "server_label": "Frankfurt", "server_public_ip": "<SERVER_PUBLIC_IP>"}
```

**[mac]** `tunnel` is the tunnel's name in the WireGuard app (macOS calls it a network service, which is why the panel can use `scutil --nc status <name>`). `ssh_host` is the alias from `~/.ssh/config`. `here_label` and `server_label` name the two ends of the link at the top of the page. `server_public_ip` is shown next to `10.8.0.1`; leave it out and the panel shows the address the server reports for itself.

The file is checked at start-up. A name that starts with `-` or contains a space stops the panel with an error. Those values end up as command-line arguments, and a value like `-oProxyCommand=…` would otherwise become an option to `ssh`.

## 9.7 Optional: AdGuard Home and Healthchecks.io logins

Both secrets go into the macOS Keychain, typed by you. The panel reads them only at the moment it needs them. Each command ends with `-w` and no value, so `security` asks for the secret and it never lands in your shell history.

```bash
security add-generic-password -U -s vpnpanel-adguard -a <ADGUARD_USERNAME> -l "vpnpanel: AdGuard Home 10.8.0.1" -w
```

**[mac]** Stores the AdGuard Home dashboard login from 8.6: `<ADGUARD_USERNAME>` is the username, and the prompt asks for the password. Without it, the AdGuard cards show a "not set up" state and everything else works.

The panel logs in once per launch and then uses AdGuard's session cookie. With HTTP Basic auth on every call, AdGuard would check the password hash each time (bcrypt, slow on purpose), which on the reference server cost about 2 % of its CPU while the panel was open. After a rejected login the panel stops trying until you press **Retry**. That matters because AdGuard Home locks an address out for 15 minutes after 5 failures.

```bash
security add-generic-password -U -s vpnpanel-healthchecks -a readonly -l "vpnpanel: Healthchecks.io read-only API key" -w
```

**[mac]** Stores a Healthchecks.io **read-only** API key. Create it in your Healthchecks.io project's settings, under API access (the page may look different by the time you read this). The Alerts card then shows each check's status, last ping, outages and an up/down timeline.

**Why read-only:** a read-write key's answers include your checks' **ping URLs**. Anyone holding one can send fake "all good" pings and hide an outage from you. The panel refuses a read-write key: if an answer contains ping URLs, it discards the data and asks for the read-only key instead. If your account still has Healthchecks.io's sample check from sign-up, it appears on the card too; delete it on healthchecks.io if you don't use it.

## 9.8 Start it for real

```bash
./panel/run.sh
```

**[mac, tunnel on]** Starts the panel and opens `http://127.0.0.1:8765` with a one-time sign-in link. Within a few seconds the status pill at the top should say **All systems nominal**, or name the warnings, which are the same ones `monthly-check.sh` would print. Stop it with Ctrl-C; that also closes the shared SSH connection and logs out of AdGuard Home. If you turn the tunnel off, the page shows a **Tunnel down** state with a **Connect** button instead of errors.

```bash
./panel/run.sh --parity
```

**[mac, tunnel on]** Runs `./server/monthly-check.sh` and the panel's own checks back to back and compares them line by line: `=` identical, `≈` only a changing number differs (memory, uptime), `≠` a real difference. The last line counts them; it should end in `0 different`. Use it after changing either side, to prove the panel and the script agree on what "healthy" means.

Useful flags: `--port N` if 8765 is taken, `--no-browser` to open the page yourself (the sign-in link only works for that launch).

## 9.9 What the buttons do on the server

Everything the panel does falls into one of three tiers:

| Tier | Examples | What happens |
|---|---|---|
| **read** | refresh, run the monthly check, speed test | Runs right away |
| **safe change** | AdGuard: pause protection for 10 minutes, block or unblock a domain; connect the tunnel | One click, with an **undo** for 10 minutes for the AdGuard changes |
| **risky** | backup and delete older backups, full-upgrade, reboot, AdGuard Home update | A confirmation that lists the exact commands, then a live log, then a **verified** result |

How the risky jobs work, and why:

- **Monthly check** and **backup** run the repository's own scripts on your Mac (`./server/monthly-check.sh vpn`, `./server/backup.sh vpn`). The backup job deletes older backups only after the new file decrypts and contains the key files, and only the exact files the confirmation listed.
- **Full-upgrade** starts the same `apt-get` command as [6.3](06-operations.md#63-maintenance-routine), as a `systemd-run --collect --unit=apt-monthly` job. A systemd job finishes even if your SSH session drops halfway (your SSH runs through the tunnel, and the tunnel runs through the server being upgraded). The panel follows the job with `journalctl -u apt-monthly -f -o json` and takes the result from systemd's own "finished" or "failed" message. If SSH drops, it reconnects and resumes the log where it left off.
- **Reboot** records the boot ID, schedules `systemctl reboot` 3 seconds later, waits for the server to go away and come back, then checks the **boot ID changed** and WireGuard, both monitoring timers and AdGuard Home are active. Your Mac has no internet for about a minute meanwhile, because all its traffic goes through the server.
- **AdGuard Home update** takes a backup first, then runs AdGuard's own updater in a systemd job, as in [8.11](08-adguard-home.md#updating-adguard-home), and checks the version and the service afterwards.
- **Speed test** runs macOS's `networkQuality` through the tunnel. It reports capacity and latency under load, split into new connections next to the load (queues on the path) and requests on the loaded connections themselves (their own buffers), because the single "RPM" number blends the two.

Only one job runs at a time, and every job writes a start and an end line to `panel/audit.log`.

*On the reference setup, the monthly check, backup, AdGuard Home update and speed test have been run for real through the panel or its backend. Full-upgrade and reboot have only run in demo mode and the unit tests: not tested on the reference setup. Watch the first real run, and keep [6.4](06-operations.md#64-recovery) at hand.*

## 9.10 Optional: a menu-bar app

Instead of starting `run.sh` in a terminal, you can let a small Mac app own the panel. It sits in the menu bar as a glyph of the link (your Mac → the server): **solid green** = all OK, **amber + a number** = warnings, **broken red** = tunnel off, **hollow** = unknown or the panel isn't running. The shape carries the state and the colour only repeats it, so it reads without colour too. Its menu shows the verdict, the link with the RTT and moving packets, each warning (hover it for the exact command behind the check), traffic against your cap, AdGuard, any running job, and a few actions: **Open Panel**, **Connect Tunnel**, **Pause AdGuard for 10 Minutes / Resume**, **Refresh Server Checks**, **Start at Login**, **Quit**.

It needs Apple's Swift compiler, which comes with Xcode or the Command Line Tools (`xcode-select --install`). There's no Xcode project and no third-party code.

```bash
./panel/macapp/build.sh --install
```

**[mac]** Compiles the app, signs it ad hoc (enough to run your own build on Apple silicon; it isn't a Developer ID signature), and moves it to `~/Applications/VPN Panel.app`. It stores the path of `panel/` and of your `python3` inside the app, so run it again if you move the folder or change Python.

```bash
open ~/Applications/"VPN Panel.app"
```

**[mac, tunnel on]** Starts the app, and the app starts the panel (the same backend as `run.sh`, in live mode). Click the glyph to see the menu, then **Open Panel** for the full page. Add `--args --demo` to the `open` command for fake data. To have it start when you log in, tick **Start at Login** in its menu (macOS may ask you to approve it under System Settings → General → Login Items).

What's different about it, and why:

- **Only one panel at a time.** The app and `run.sh` share the SSH connection socket, so start one or the other. While the app runs, use **Open Panel** instead of `run.sh`; `run.sh` would stop with "port in use". A second copy of the app notices the first and exits.
- **Lighter polling when no page is open.** A visible page still gets the full pace from 9.2. With only the menu bar watching, the panel checks the Mac every 10 s, the agent's `live` tier every minute, `status` every 5 minutes and `slow` every 3 hours (its two test queries show up in AdGuard Home's statistics, and the app may run all day). Each request from the app renews a 45-second *lease*; if the app hangs or the Mac sleeps, polling stops by itself.
- **One verdict.** The menu's "All OK / N warnings" comes from the panel's own check lines, the same ones as the page and `monthly-check.sh`, so the two can't disagree.
- **Same security gate.** The app creates the sign-in token and hands it to the panel on its standard input, not as a command-line argument or environment variable (`ps` can show both). That pipe also works as a lifeline: if the app quits or crashes, the panel sees the pipe close and stops, so nothing is left holding the port or the SSH connection. Its actions appear in `panel/audit.log` with "(menu bar)".

If the menu says **Panel stopped**, choose **Open Backend Log** (it opens `panel/.run/menubar.log`), fix what it names, then **Restart Backend**.

## 9.11 Updates, backups, troubleshooting, uninstall

**Updating:** `git pull`, then rerun `./panel/run.sh --test` (and `./panel/macapp/build.sh --install` if you use the menu-bar app: quit it first). If the agent changed (`git log -p panel/server/vpnpanel-agent`), install it again as in 9.5 and take a backup. If you change `server/monthly-check.sh`, change [panel/vpnpanel/monthly.py](../panel/vpnpanel/monthly.py) to match and run `--parity`.

**Backups:** the agent is in `server/backup.sh` (9.5). On the Mac, nothing needs backing up: the panel keeps only its audit log and speed-test history in `panel/`.

| Symptom | Likely cause | Fix |
|---|---|---|
| `Python >= 3.11 needed` | macOS's own Python is older | `brew install python`, or run with `PYTHON=/opt/homebrew/bin/python3 ./panel/run.sh` |
| `Port 8765 is in use` | The panel is already running, in a terminal or in the menu-bar app (9.10) | `lsof -nP -iTCP:8765 -sTCP:LISTEN`; with the app running, use its **Open Panel** |
| A page keeps showing "Not signed in" after the app restarted | The page's sign-in belonged to the previous launch | Close the tab and use **Open Panel** |
| "Not signed in to this panel launch" | The panel restarted, and the old sign-in belonged to the previous launch | Run `./panel/run.sh` again: it opens a new sign-in link |
| Every server card "stale", SSH failed | Tunnel off, or `ssh vpn` doesn't work non-interactively | Turn the tunnel on; try `ssh -o BatchMode=yes vpn true` in a terminal. The panel retries with backoff |
| `sudo: a password is required` in the SSH error | Non-root user without passwordless sudo | Log in as root via the `vpn` alias, or give the user passwordless sudo (9.5) |
| Tunnel card says `No service` | The tunnel's name in the WireGuard app isn't `wg-vpn` | Set `"tunnel"` in `panel/settings.json` (9.6) |
| AdGuard or Alerts card asks for a login | No Keychain item yet, or the password changed | Run the matching command from 9.7 again, then **Retry** on the card |
| Settings error at start-up | A value in `panel/settings.json` failed validation | The message names the key; fix it or delete the file |

**Uninstall:**

1. Stop the panel (Ctrl-C). If you installed the menu-bar app: untick **Start at Login**, **Quit** it, and delete `~/Applications/VPN Panel.app`.
2. Remove the agent:

   ```bash
   ssh vpn 'sudo rm /usr/local/sbin/vpnpanel-agent'
   ```

   **[mac, tunnel on]** Deletes the only file the panel added to the server. Take a new backup afterwards (`backup.sh` skips the file when it's gone).

3. Remove the Keychain items, if you made them:

   ```bash
   security delete-generic-password -s vpnpanel-adguard; security delete-generic-password -s vpnpanel-healthchecks
   ```

   **[mac]** Deletes both stored secrets.

4. Delete the local files: `panel/audit.log`, `panel/speedtests.jsonl`, `panel/settings.json`, `panel/.run/` and `panel/macapp/build.noindex/`.

---

## Checkpoint

You can see the whole VPN on one page on your Mac: tunnel, server health (the same lines as `monthly-check.sh`), traffic, updates, backups and, if you set them up, AdGuard Home and your alerts. The server gained one read-only, root-owned script and nothing that listens. The panel exists only while `run.sh` (or the optional menu-bar app) runs.

Prove it:

```bash
./panel/run.sh --test 2>&1 | tail -1; ssh vpn 'sudo ls -l /usr/local/sbin/vpnpanel-agent; sudo ss -lntup | grep -c python'; ./panel/run.sh --parity | tail -3
```

**[mac, tunnel on]** Should print `OK`, the agent as `-rwxr-x--- 1 root root`, `0` (no Python process listening on the server), and a parity summary ending in `0 different`.

[← Part 8](08-adguard-home.md) · [Home](../README.md)
