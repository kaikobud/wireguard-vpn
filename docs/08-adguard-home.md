# Part 8: AdGuard Home

[← Part 7](07-troubleshooting.md) · [Course home](../README.md) · [Next: Part 9, next steps →](09-next-steps.md)

**What you'll do:** run your own DNS resolver on the server. It refuses to resolve ad, tracker and malware domains, and forwards everything else to its upstream resolver over DNS over HTTPS. It listens only on the tunnel address, so the internet can't use it. Then you point your Mac at it, prove that no plain DNS leaves the server, and add it to your monitoring, backups and maintenance.

**Time:** about 1 hour.

**You need:** the server from [Part 6](06-operations.md), with `ssh vpn` working while the tunnel is on, and your backup up to date. The firewall procedure from [5.2 Step 3](05-hardening.md#step-3-change-the-firewall-safely): this part uses it once. A password manager entry for the dashboard login. This part is optional: everything before it works without it.

## Contents

- [8.1 What it does and how it fits](#81-what-it-does-and-how-it-fits)
- [8.2 Look first](#82-look-first)
- [8.3 Download and verify the release](#83-download-and-verify-the-release)
- [8.4 Install the service from its own directory](#84-install-the-service-from-its-own-directory)
- [8.5 Start it after WireGuard](#85-start-it-after-wireguard)
- [8.6 Run the setup wizard through SSH](#86-run-the-setup-wizard-through-ssh)
- [8.7 Review what the wizard chose](#87-review-what-the-wizard-chose)
- [8.8 Open DNS and the dashboard, tunnel-only](#88-open-dns-and-the-dashboard-tunnel-only)
- [8.9 Prove nothing leaves as plain DNS](#89-prove-nothing-leaves-as-plain-dns)
- [8.10 Switch the Mac and test](#810-switch-the-mac-and-test)
- [8.11 Monitoring, backups, updates, undo](#811-monitoring-backups-updates-undo)
- [Checkpoint](#checkpoint)

---

## 8.1 What it does and how it fits

Every connection starts with a DNS lookup: before your browser can fetch `ads.example.net`, it asks a resolver for that name's address. A **blocking resolver** keeps a list of ad, tracker and malware domains. For a name on the list, it answers `0.0.0.0` (an address that goes nowhere), so the connection fails at once, and the ad never loads. Every other name it resolves normally.

Because this works at the DNS level, it covers **every app on the Mac** that uses the system resolver, not just one browser. Browser extensions can't reach apps; DNS blocking can.

AdGuard Home is such a resolver, with a web dashboard that shows every query and lets you unblock a domain with one click. On your server it fits like this:

```
Mac ──tunnel──► wg0 10.8.0.1 ──► AdGuard Home :53 ──DNS over HTTPS──► upstream resolver
                                 dashboard :80 on 10.8.0.1, tunnel only
```

**What changes for privacy:**

| | Before this part | After this part |
|---|---|---|
| Who resolves your names | Cloudflare (`DNS = 1.1.1.1, 1.0.0.1` from Part 3) | AdGuard Home on your server, which asks its upstream (Cloudflare in this part) |
| What your Wi-Fi and ISP see | Nothing: the queries are inside the tunnel | The same |
| What your VPS provider's network sees | Your queries in plain text: the server forwards the Mac's ordinary UDP DNS to `1.1.1.1` | Only encrypted HTTPS to the upstream resolver |
| What the upstream resolver sees | Every name you look up, from your server's IP | The same, minus the blocked names |
| What's stored on your server | Nothing | A query log: every name your Mac looked up, for as long as you keep it (7 days in 8.7) |

So the gain is ad and tracker blocking, plus encrypted DNS from the server onwards. The cost is one more service to keep running: with your Mac's DNS pointing at it, **if AdGuard Home is down, no names resolve**, and to you that's an outage (8.11 covers monitoring it).

**What it can't do:**

- Block ads served from the same domain as the content you want. Some video and social sites do that, and DNS sees only the name.
- Help an app that uses its own DNS. A browser set to its own DNS over HTTPS provider ([4.4](04-verify.md#44-dns-leak-test)) skips the system resolver, and with it AdGuard Home.

**Tested with:** AdGuard Home v1.0.3 on Ubuntu 24.04, December 2026. It isn't an apt package, and its setup screens and config keys change between releases. Read the release notes of the version you download, and compare the config keys in 8.7 with your own file.

Its docs: <https://github.com/AdguardTeam/AdGuardHome> (README and wiki).

---

## 8.2 Look first

```bash
free -m
```

**[server]** Shows memory. AdGuard Home used about 60–80 MB of RAM on the reference setup with its default blocklist. On a 1 GB server, check that `available` has a few hundred MB to spare.

```bash
sudo ss -lntup | grep -E ':(53|80|3000) '
```

**[server]** Shows what already listens on the ports this part uses. Expected on Ubuntu: only `systemd-resolved`, on `127.0.0.53:53` and `127.0.0.54:53`. Those are its stub resolvers on the loopback addresses. AdGuard Home will bind to `10.8.0.1` instead, so the two don't clash, and you don't need to disable `systemd-resolved`. Anything on `0.0.0.0:53`, `*:53` or `*:80` would clash: find out what it is before you go on.

---

## 8.3 Download and verify the release

```bash
D=$(mktemp -d) && cd "$D" && A=$(dpkg --print-architecture) && U=https://github.com/AdguardTeam/AdGuardHome/releases/latest/download && curl -fsSL -O "$U/AdGuardHome_linux_$A.tar.gz" -O "$U/checksums.txt"
```

**[server]** Downloads the latest release for your CPU architecture (`amd64` on most VPSs, `arm64` on ARM servers) and the release's checksum list into a new temporary directory.

```bash
sha256sum -c --ignore-missing checksums.txt
```

**[server]** Must print `./AdGuardHome_linux_<ARCH>.tar.gz: OK`, where `<ARCH>` is your architecture. `--ignore-missing` skips the other platforms listed in the file.

What this proves: the archive is the one the release lists, not truncated or swapped on the way. What it doesn't prove: both files come from the same GitHub release, so a compromised release would pass too. The archive also contains a GPG signature, `AdGuardHome.sig`, which protects against that if you import and trust AdGuard's signing key. That wasn't done on the reference setup.

```bash
sudo tar -xzf AdGuardHome_linux_$A.tar.gz --no-same-owner -C /opt && /opt/AdGuardHome/AdGuardHome --version && cd / && rm -rf "$D"
```

**[server]** Unpacks the archive into `/opt/AdGuardHome` (its top-level directory), prints the version, and deletes the download directory. `--no-same-owner` makes root own the files, instead of the user IDs stored in the archive.

---

## 8.4 Install the service from its own directory

```bash
cd /opt/AdGuardHome && sudo ./AdGuardHome -s install
```

**[server]** Creates, enables and starts `AdGuardHome.service`.

**Run it from inside `/opt/AdGuardHome`.** The installer writes the *current* directory into the unit as `WorkingDirectory`, and AdGuard Home keeps its config file and its `data/` directory there. Run from the download directory, the unit points at a temporary directory. Once that's deleted, systemd can't enter it (`status=200/CHDIR`), and `Restart=always` turns that into a crash loop, every 10 seconds. That happened on the reference setup. The fix was `sudo ./AdGuardHome -s uninstall`, then installing again from `/opt/AdGuardHome`.

```bash
grep WorkingDirectory /etc/systemd/system/AdGuardHome.service && sudo chmod 700 /opt/AdGuardHome
```

**[server]** Must show `WorkingDirectory=/opt/AdGuardHome`. Then makes the directory readable by root only. Soon it will hold `AdGuardHome.yaml` with the dashboard's password hash, and `data/querylog.json` with your browsing history. AdGuard Home checks this itself: with mode `755` it logs `permcheck: warning: found unexpected permissions ... want=0700` at every start.

---

## 8.5 Start it after WireGuard

AdGuard Home will bind to `10.8.0.1`, and that address only exists once `wg-quick@wg0` has brought up `wg0`. At boot, the two services can start in any order unless you say otherwise. If AdGuard Home goes first, its bind fails with `bind: cannot assign requested address`.

```bash
sudo mkdir -p /etc/systemd/system/AdGuardHome.service.d && printf '[Unit]\n# Binds to 10.8.0.1 (wg0), so WireGuard must be up first\nWants=wg-quick@wg0.service\nAfter=wg-quick@wg0.service\n' | sudo tee /etc/systemd/system/AdGuardHome.service.d/override.conf
```

**[server]** Adds a drop-in override, which survives reinstalling the unit. `After=` orders the start: AdGuard Home waits until `wg-quick@wg0` has finished. `Wants=` also starts WireGuard if something starts AdGuard Home on its own.

```bash
sudo systemctl daemon-reload && systemctl show AdGuardHome -p After -p Wants -p DropInPaths
```

**[server]** Loads the override. `After` and `Wants` must list `wg-quick@wg0.service`, and `DropInPaths` the override file.

**Why `Wants=` and not `BindsTo=`?** `BindsTo=` would stop AdGuard Home whenever WireGuard stops. It isn't needed: a socket that's already bound **keeps working across a WireGuard stop and start**. While `10.8.0.1` is gone it receives nothing; when the address comes back, it works again without a restart. That was observed on the reference setup during the firewall apply job in 8.8. So the ordering only matters for the fresh bind at boot.

---

## 8.6 Run the setup wizard through SSH

Until the wizard is finished, AdGuard Home serves only its setup page, on **port 3000 on every address**, the public one included (`sudo ss -lntp | grep 3000` shows `*:3000`). Whoever completes the wizard first sets the admin password. Your firewall's final REJECT keeps port 3000 closed, both from the internet and from `wg0` (INPUT allows only SSH there), so you don't need a firewall rule. Use an SSH port forward instead:

```bash
ssh -N -L 3000:127.0.0.1:3000 vpn
```

**[mac, tunnel on]** Forwards your Mac's `localhost:3000` to port 3000 on the server itself. `-N` runs no remote command, so the terminal just stays open. It gets past the firewall because sshd connects to `127.0.0.1:3000` from inside the server, and INPUT accepts loopback traffic (`-i lo`).

Now open `http://localhost:3000` in your browser. The wizard's screens may differ between versions; the values are:

| Wizard field | Value | Why |
|---|---|---|
| Admin web interface: listen interface | the one showing `10.8.0.1` (`wg0`) | The dashboard is reachable only through the tunnel |
| Admin web interface: port | `80` | Plain HTTP is fine here: it travels inside the WireGuard tunnel, which encrypts it, and nothing outside the tunnel can reach it |
| DNS server: listen interface | the one showing `10.8.0.1` (`wg0`) | Not an open resolver on the internet, and no clash with `systemd-resolved` |
| DNS server: port | `53` | The `DNS =` line in a WireGuard config can't name a port |
| Username and password | your choice | Save them in your password manager |

Finish the wizard, then stop the port forward with Ctrl-C.

```bash
sudo ss -lntup | grep AdGuard
```

**[server]** Must show `10.8.0.1:53` (UDP and TCP) and `10.8.0.1:80`, and nothing on `0.0.0.0`, `*` or port 3000.

---

## 8.7 Review what the wizard chose

On v1.0.3, the wizard had already set DNS over HTTPS (DoH) to Cloudflare (`https://cloudflare-dns.com/dns-query`) as the upstream, four bootstrap servers (`1.1.1.1`, `1.0.0.1` and two Cloudflare IPv6 addresses), no fallback, a rate limit of 20 queries per second, and a query log kept for 90 days. Four changes, and why:

| Key in `AdGuardHome.yaml` | Wizard set | Change to | Why |
|---|---|---|---|
| `bootstrap_dns` | Cloudflare IPv4 + IPv6 | `1.0.0.1`, `1.1.1.1`, `9.9.9.9` | The IPv6 entries are dead weight on a server without IPv6. A non-Cloudflare entry means looking up the upstreams' names doesn't depend on one company. |
| `fallback_dns` | `[]` | `https://dns.quad9.net/dns-query` | Used when the upstream fails, so a Cloudflare outage doesn't take your DNS with it |
| `ratelimit` | `20` | `0` (off) | The limit is per client subnet (`ratelimit_subnet_len_ipv4: 24`), so all your tunnel clients share one budget of 20 queries per second, and a single page load can burst past it. A rate limit protects public resolvers from abuse; yours is reachable only through the tunnel. |
| `querylog.interval` | `90d` | `7d` | Long enough to find out what blocked a site that broke yesterday, without keeping three months of browsing history on a rented server |

**Bootstrap, in one paragraph:** the upstream is a *name*, `cloudflare-dns.com`. Before AdGuard Home can send DoH to it, it needs that name's IP address, so it asks the bootstrap servers, by IP, over plain DNS. These lookups of the upstreams' own names are the **only** plain port-53 traffic that should leave your server. 8.9 checks that.

You can make these changes in the dashboard (Settings → DNS settings, and General settings for the query log) or in the file. Edit the file only while AdGuard Home is **stopped**: it rewrites the file whenever settings change, and could overwrite your edit.

```bash
sudo systemctl stop AdGuardHome && sudo cp -p /opt/AdGuardHome/AdGuardHome.yaml /root/AdGuardHome.yaml.wizard
```

**[server]** Stops AdGuard Home (nothing uses it yet) and keeps a copy of the wizard's file, to compare with and to go back to.

```bash
sudo sed -i -e '/^    - 2606:4700:4700::1001$/d' -e '/^    - 2606:4700:4700::1111$/d' -e 's|^    - 1.1.1.1$|    - 1.1.1.1\n    - 9.9.9.9|' -e 's|^  fallback_dns: \[\]$|  fallback_dns:\n    - https://dns.quad9.net/dns-query|' -e 's|^  ratelimit: 20$|  ratelimit: 0|' -e 's|^  interval: 90d$|  interval: 7d|' /opt/AdGuardHome/AdGuardHome.yaml
```

**[server]** Makes the four changes from the table. The patterns match the v1.0.3 file exactly. If your file differs, a pattern silently matches nothing, which is why the next command checks.

```bash
sudo diff /root/AdGuardHome.yaml.wizard /opt/AdGuardHome/AdGuardHome.yaml | grep -v password
```

**[server]** Shows only the changed lines: the two IPv6 bootstraps removed, `9.9.9.9` and the Quad9 fallback added, `ratelimit: 0` and `interval: 7d`. Only `querylog` had `90d`; `statistics` keeps its `1d`. If a change is missing, make it with `sudo nano`.

```bash
sudo sh -c 'cd /opt/AdGuardHome && ./AdGuardHome --check-config -c AdGuardHome.yaml -w /opt/AdGuardHome' && sudo systemctl start AdGuardHome && sudo rm /root/AdGuardHome.yaml.wizard
```

**[server]** Checks the file before starting the service, then starts it and deletes the copy (it holds the password hash). The check runs inside `sudo sh -c` because the directory is now root-only, so a non-root user can't `cd` into it. If the check fails, nothing starts: copy `/root/AdGuardHome.yaml.wizard` back and look again.

If you'd rather keep no query log at all, turn it off in the dashboard (Settings → General settings). You lose the easiest way to find out why a site broke.

---

## 8.8 Open DNS and the dashboard, tunnel-only

Your Mac reaches AdGuard Home through the tunnel, so it arrives on `wg0` and goes through INPUT, where only SSH is allowed so far. Add three rules to `rules.v4`, right after the SSH rule and above the final REJECT, using the [5.2 Step 3](05-hardening.md#step-3-change-the-firewall-safely) procedure: backup, revert timer, server-side apply job.

Only the IPv4 file changes. AdGuard Home listens on `10.8.0.1`, an IPv4 address, and `rules.v6` keeps rejecting everything new on IPv6 except SSH on `wg0` and WireGuard.

```bash
sudo cp -p /etc/iptables/rules.v4 /etc/iptables/rules.v4.bak
```

**[server]** Saves the current rules as the rollback target.

```bash
cd /etc/iptables && sudo sh -c "awk '/--dport 22 -j ACCEPT/ {print; print \"-A INPUT -i wg0 -d 10.8.0.1/32 -p udp -m udp --dport 53 -j ACCEPT\"; print \"-A INPUT -i wg0 -d 10.8.0.1/32 -p tcp -m conntrack --ctstate NEW -m tcp --dport 53 -j ACCEPT\"; print \"-A INPUT -i wg0 -d 10.8.0.1/32 -p tcp -m conntrack --ctstate NEW -m tcp --dport 80 -j ACCEPT\"; next} {print}' rules.v4 > rules.v4.new" && diff rules.v4 rules.v4.new; sudo iptables-restore --test < rules.v4.new && echo "syntax OK"
```

**[server]** Writes a new file with the three rules right after the SSH rule, shows the difference (three added lines), and checks the syntax without loading anything.

Why each part:

- **`-i wg0`:** only traffic that came through the tunnel.
- **`-d 10.8.0.1/32`:** only traffic addressed to the tunnel address. Without it, a client could also reach these ports on the server's public address *through* the tunnel. Nothing listens there today; with `-d`, a later "listen on all addresses" mistake still isn't exposed.
- **TCP 53 as well as UDP:** DNS falls back to TCP when an answer doesn't fit in a UDP packet. The server sets the "truncated" flag and the client asks again over TCP. That happens with large DNSSEC answers and long record lists.
- **No rule for port 3000:** the wizard is finished, and you reached it over SSH anyway.
- **No cloud firewall change** ([2.5](02-server-setup.md#25-is-there-a-cloud-firewall)): this traffic arrives inside the tunnel, not on a public port.
- **The [5.5](05-hardening.md#55-least-privilege-forwarding) private-range REJECT doesn't get in the way:** it's in FORWARD. Queries to `10.8.0.1` are addressed to the server itself, so they go through INPUT.

```bash
sudo systemd-run --unit=fw-revert --on-active=5min sh -c 'systemctl stop wg-quick@wg0; cp -p /etc/iptables/rules.v4.bak /etc/iptables/rules.v4; iptables-restore < /etc/iptables/rules.v4; systemctl start wg-quick@wg0'
```

**[server]** The safety net: in five minutes, the server puts the old file back and reloads it, with WireGuard stopped around the reload, unless you cancel it. (If `systemd-run` says the unit already exists, see the note in 5.2 Step 3.)

```bash
sudo mv /etc/iptables/rules.v4.new /etc/iptables/rules.v4 && sudo systemd-run --unit=fw-apply sh -c 'systemctl stop wg-quick@wg0; iptables-restore < /etc/iptables/rules.v4; systemctl start wg-quick@wg0'
```

**[server]** Puts the new file in place and applies it as a job on the server. Your session freezes when WireGuard stops; if it doesn't recover by itself, close it and reconnect with `ssh vpn` after 10–15 seconds.

```bash
sudo iptables -S INPUT && sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE
```

**[server, new session]** The three new rules must sit after the SSH rule and above the final REJECT, and the MASQUERADE count must be `1`.

```bash
dig +short @10.8.0.1 example.org && dig +short @10.8.0.1 doubleclick.net && dig +tcp +short @10.8.0.1 example.org && curl -s -o /dev/null -w 'dashboard HTTP %{http_code}\n' http://10.8.0.1/
```

**[mac, tunnel on]** Tests from the Mac before you change its DNS: a normal address for `example.org`; `0.0.0.0` for `doubleclick.net`, an ad domain on the default blocklist; the same normal lookup over TCP; and an HTTP status from the dashboard (`200`, or a redirect to the login page such as `302`).

```bash
sudo systemctl stop fw-revert.timer && sudo rm /etc/iptables/rules.v4.bak
```

**[server]** Everything works, so cancel the rollback and delete the backup.

---

## 8.9 Prove nothing leaves as plain DNS

A DNS leak test shows only *which* resolver receives your queries, not *how* they got there. If AdGuard Home forwarded to Cloudflare over plain UDP, the leak test would look exactly the same as with DoH. So check on the wire:

```bash
sudo timeout 10 tcpdump -ni <WAN_IF> -l 'port 53' & sleep 1; for n in github.com wikipedia.org leakcheck-$RANDOM.example.net; do dig +short @10.8.0.1 $n > /dev/null; done; wait
```

**[server]** Captures port-53 traffic on the internet-facing interface for 10 seconds while asking AdGuard Home for three names. One of them is new each time, so it can't come from the cache.

Expected: **no** packets for those three names. At most you may see a few lookups of `cloudflare-dns.com` or `dns.quad9.net` sent to your bootstrap servers, when AdGuard Home refreshes their addresses. A line with `A? github.com` means a plain upstream is configured somewhere: check `upstream_dns` and `fallback_dns` in 8.7.

---

## 8.10 Switch the Mac and test

In the WireGuard app, select `wg-vpn` → **Edit**, change the DNS line to:

```ini
DNS = 10.8.0.1
```

and **Save**. Then reconnect, so the new setting is certain to apply:

```bash
scutil --nc stop wg-vpn; sleep 2; scutil --nc start wg-vpn
```

**[mac]** Deactivates and reactivates the tunnel, the same as clicking **Deactivate** and **Activate** in the app.

**Why only one address?** It's tempting to add `1.1.1.1` as a backup. But macOS doesn't strictly treat a second resolver as a fallback: it may send some queries to either one. Ads would then load whenever a query happened to go to `1.1.1.1`, and the blocking would look random. If AdGuard Home is ever down, switch the line back by hand (8.11).

```bash
dig example.org | grep SERVER && dig +short doubleclick.net
```

**[mac, tunnel on]** Now without `@`, so the system's resolver is used: it must say `SERVER: 10.8.0.1#53`, and the ad domain must return `0.0.0.0`.

```bash
dig +short whoami.akamai.net && dig @1.1.1.1 whoami.cloudflare ch txt +short
```

**[mac, tunnel on]** The first shows which resolver reached Akamai's nameservers on your behalf: a Cloudflare address, because AdGuard Home's upstream is Cloudflare. The second must still show `<SERVER_PUBLIC_IP>`.

Repeat the browser [DNS leak test from 4.4](04-verify.md#44-dns-leak-test) (dnsleaktest.com, extended test). You should see only your upstream (Cloudflare, with the settings above), at a location near your server, and never your ISP.

One detail you may notice: `dig +short TXT whoami.ds.akahelp.net` reports an `ecs` field with your *server's* network (a `/24`). On the reference setup it appeared the same when asking `1.1.1.1` directly, and AdGuard Home's own ECS option (`edns_client_subnet`) is off. So it seems to be added by the upstream resolver for Akamai. It shows your server's network, not your home address.

Open the dashboard at `http://10.8.0.1/` with the tunnel on and log in. The query log should list your Mac as `10.8.0.2`.

---

## 8.11 Monitoring, backups, updates, undo

### Monitoring

Your Mac now depends on AdGuard Home for every name. `Restart=always` brings it back after a crash, but a crash loop (like the `WorkingDirectory` one in 8.4) would go unnoticed. If you set up the [6.2](06-operations.md#62-monitoring) health check, make AdGuard Home part of it:

```bash
sudo sed -i 's/^#EXTRA_UNITS=.*/EXTRA_UNITS=AdGuardHome/' /etc/wg-monitor.env && sudo grep -n '^EXTRA_UNITS' /etc/wg-monitor.env
```

**[server]** Turns on the `EXTRA_UNITS` line that the 6.2 template ships commented out. It must print exactly one line, `EXTRA_UNITS=AdGuardHome`. If it prints nothing, add that line with `sudo nano /etc/wg-monitor.env`.

```bash
sudo systemctl start wg-healthcheck.service && systemctl is-active AdGuardHome
```

**[server]** Sends one ping with the new setting and confirms AdGuard Home is active. Your `vpn up` check should stay green on healthchecks.io. From now on it sends `/fail` when either WireGuard or AdGuard Home isn't active.

[`monthly-check.sh`](../server/monthly-check.sh) already includes AdGuard Home once it's installed: it checks that the service is active, that it resolves and blocks, that ports 53 and 80 are open only on `wg0`, and whether a newer release exists. In the [6.3](06-operations.md#monthly-about-15-minutes) monthly routine, add `AdGuardHome` to the post-reboot `is-active` check.

### Backups

[`backup.sh`](../server/backup.sh) already includes `AdGuardHome.yaml`, the unit and the override ([6.1](06-operations.md#what-to-back-up)). It leaves out `data/` on purpose: the query log is your browsing history, the statistics don't matter, and the blocklists download again by themselves. Take a backup now, and again after you unblock a domain or change a setting: allow rules live in `AdGuardHome.yaml`.

```bash
./server/backup.sh vpn
```

**[mac, from the repository folder]** Writes a new encrypted backup and lists its contents. Three new lines should appear: `opt/AdGuardHome/AdGuardHome.yaml`, `etc/systemd/system/AdGuardHome.service` and its `override.conf`. Then delete the older backup, as in 6.1.

### Updating AdGuard Home

apt and unattended-upgrades never update AdGuard Home. When `monthly-check.sh` reports a newer release, read its release notes on GitHub, then:

```bash
./server/backup.sh vpn && ssh vpn 'sudo /opt/AdGuardHome/AdGuardHome --update; sleep 5; sudo /opt/AdGuardHome/AdGuardHome --version; systemctl is-active AdGuardHome'
```

**[mac]** Backs up first, then lets AdGuard Home download the new release, replace its own binary and restart its service. DNS stops for a few seconds. It should print the new version and `active`. **Not tried on the reference setup:** v1.0.3 was the newest release when it was tested. If it fails, the dashboard shows the same update in a banner at the top.

### Reinstalling after a rebuild

When you rebuild on a new server ([6.4](06-operations.md#rebuilding-on-a-new-server)), the restored backup brings back `AdGuardHome.yaml`, the unit and the override, and `rules.v4` already contains the three rules from 8.8. Only the program itself is missing. **Not rehearsed on the reference setup.**

1. Download, verify and unpack the release as in [8.3](#83-download-and-verify-the-release). The archive doesn't contain `AdGuardHome.yaml`, so your restored settings stay in place.
2. Skip `-s install`: the restored unit file already has `WorkingDirectory=/opt/AdGuardHome`.
3. Lock down the directory and enable the restored unit:

   ```bash
   sudo chmod 700 /opt/AdGuardHome && sudo systemctl daemon-reload && sudo systemctl enable AdGuardHome
   ```

   **[server]** Enables AdGuard Home at boot without starting it now. Starting it would also start WireGuard (`Wants=`) before the rebuild's reboot. The reboot in 6.4 starts both, in the right order, and AdGuard Home starts with your saved settings, without the wizard.

4. After the reboot: `ssh vpn 'systemctl is-active AdGuardHome; sudo ss -lntup | grep AdGuard'` must show `active` and the three sockets on `10.8.0.1`.

### Symptoms and fixes

| Symptom | Likely cause | Fix |
|---|---|---|
| Tunnel up, handshake fresh, but **no website loads** | AdGuard Home stopped, or its firewall rules are missing | `dig @10.8.0.1 example.org` from the Mac. A timeout: `ssh vpn 'systemctl status AdGuardHome; sudo iptables -S INPUT \| grep "dport 53"'`. Quick escape while you fix it: `wg-vpn` → **Edit** → `DNS = 1.1.1.1, 1.0.0.1` → **Save** |
| `AdGuardHome` restarts every 10 seconds, `status=200/CHDIR` | `WorkingDirectory` points at a directory that doesn't exist | Uninstall and install again from `/opt/AdGuardHome` (8.4) |
| After a reboot, `bind: cannot assign requested address` in `journalctl -u AdGuardHome` | It started before `wg0` existed: the override is missing or wrong | 8.5 |
| One site or app broken, others fine | A blocklist entry | Dashboard → **Query log**, show only blocked queries, find the domain, **Unblock**. Then take a backup. |
| Ads still appear in one browser | That browser uses its own DNS over HTTPS | Set the browser to use the system's DNS ([4.4](04-verify.md#44-dns-leak-test)) |
| Healthchecks DOWN email, but the VPN works | AdGuard Home is down while WireGuard is up (`EXTRA_UNITS`) | `ssh vpn 'journalctl -u AdGuardHome -n 30 -o cat'` |

[Part 7.2](07-troubleshooting.md#72-symptom-cause-fix) has the general DNS row; this table is the AdGuard Home part of it.

### Undo it

1. On the Mac: `wg-vpn` → **Edit** → `DNS = 1.1.1.1, 1.0.0.1` → **Save**, then reconnect.
2. On the server: `sudo sh -c 'cd /opt/AdGuardHome && ./AdGuardHome -s uninstall'`, then `sudo rm -r /etc/systemd/system/AdGuardHome.service.d && sudo systemctl daemon-reload`.
3. Remove the three rules from `rules.v4` with the same safe procedure as 8.8 (backup, revert timer, apply job).
4. Remove `EXTRA_UNITS=AdGuardHome` from `/etc/wg-monitor.env`, delete `/opt/AdGuardHome` (`sudo rm -r`), and take a new backup.

**Alternatives:** Pi-hole works on the same idea. Unbound is a plain recursive resolver with no blocking dashboard: it asks the root and authoritative nameservers itself instead of trusting one upstream.

---

## Checkpoint

Your Mac now resolves every name through AdGuard Home on `10.8.0.1`. Ad and tracker domains get `0.0.0.0`, everything else goes upstream over DNS over HTTPS, and the only plain DNS leaving the server is the bootstrap lookups of the upstreams' own names. The resolver and its dashboard are reachable only through the tunnel, start after WireGuard at boot, are part of your health check and backup, and you know how to update, rebuild and undo them.

Prove it:

```bash
dig example.org | grep SERVER; dig +short doubleclick.net; ssh vpn 'systemctl is-active AdGuardHome; sudo ss -lntup | grep AdGuard | grep -c "10\.8\.0\.1:"; sudo ss -lntup | grep AdGuard | grep -vc "10\.8\.0\.1:"; sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE'
```

**[mac, tunnel on]** Should print `SERVER: 10.8.0.1#53(10.8.0.1)`, `0.0.0.0`, `active`, `3` (sockets on the tunnel address), `0` (sockets anywhere else) and `1` (one MASQUERADE).

### Self-test (answers in [answers.md](answers.md#part-8))

1. Why bind AdGuard Home to `10.8.0.1`, and what boot-order problem does that create? Why is `Wants=` + `After=` enough, without `BindsTo=`?
2. The DNS leak test shows only Cloudflare. Does that prove AdGuard Home talks to Cloudflare over DNS over HTTPS? How do you check, and which plain port-53 traffic is still expected?
3. The firewall rules for DNS use `-i wg0 -d 10.8.0.1/32` and open TCP 53 as well as UDP 53. What does each part add?
4. You ran `./AdGuardHome -s install` from the download directory, then deleted it. What happens, and why?
5. Why not use `DNS = 10.8.0.1, 1.1.1.1` so the Mac has a backup resolver? What do you do instead when AdGuard Home is down?

[← Part 7](07-troubleshooting.md) · [Course home](../README.md) · [Next: Part 9, next steps →](09-next-steps.md)
