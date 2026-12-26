# Part 6: Operations

[← Part 5](05-hardening.md) · [Course home](../README.md) · [Next: Part 7, troubleshooting →](07-troubleshooting.md)

**What you'll do:** make the server something you can afford to lose. You'll keep an encrypted backup of every file you configured and prove it matches the live server. You'll get an email when the VPN goes down or traffic nears your plan's allowance. You'll set up a monthly and yearly routine for what automation can't see, and a plan for the bad days: a broken change, a dead server, a lost Mac.

**Time:** 1–1.5 hours, then about 15 minutes a month.

**You need:** the hardened server from [Part 5](05-hardening.md), with `ssh vpn` working while the tunnel is on; [Homebrew](https://brew.sh) on your Mac; your password manager; and, for the alerts, a free [Healthchecks.io](https://healthchecks.io) account. Run the **[mac]** commands from the root of your copy of this repository, because they call scripts in [`server/`](../server/).

A personal VPN usually dies in one of three ways: a change breaks it and there's no backup; it's been down for a week before anyone notices; or slow rot catches up with it (an expired payment card, an alert that stopped working, an OS out of support). This part covers all three.

## Contents

- [6.1 Encrypted backups](#61-encrypted-backups)
- [6.2 Monitoring](#62-monitoring)
- [6.3 Maintenance routine](#63-maintenance-routine)
- [6.4 Recovery](#64-recovery)
- [Checkpoint](#checkpoint)

---

## 6.1 Encrypted backups

### What to back up

Everything you typed or generated on the server lives in a handful of files. Everything else came from Ubuntu's packages and can be installed again. So the backup is tiny: a few kilobytes.

| Files | From | Why they matter |
|---|---|---|
| `/etc/wireguard/` (`wg0.conf`, `server.key`, `server.pub`, `clients/`) | [2.7](02-server-setup.md#27-install-and-configure-wireguard-by-hand) | The **server's private key**: restore it on a new server and your Mac connects without any key changes. Also the peer list. |
| `/etc/iptables/rules.v4`, `rules.v6` | [2.6](02-server-setup.md#26-the-os-firewall), [5.2](05-hardening.md#52-ssh-only-through-the-tunnel) | The firewall, including "SSH only on `wg0`" |
| `/etc/sysctl.d/99-wireguard.conf` | 2.7 | IP forwarding |
| `/etc/ssh/sshd_config.d/10-hardening.conf` | [5.1](05-hardening.md#51-ssh-keys-only) | Keys-only SSH |
| `/etc/fail2ban/jail.local` | [5.3](05-hardening.md#53-fail2ban) | The SSH jail and its ignore list |
| `/etc/apt/apt.conf.d/52unattended-reboot` | [5.4](05-hardening.md#54-automatic-security-updates) | Automatic reboots |
| `/etc/wg-monitor.env`, the two monitoring scripts and their systemd units | [6.2](#62-monitoring) | Monitoring, including the ping URLs |
| AdGuard Home's config file, unit and override | [Part 8](08-adguard-home.md) | Its settings and your allow rules. Its query log is left out on purpose: it's your browsing history. |

Left out: program files (apt reinstalls them), vnStat's traffic history (only statistics) and logs.

The backup holds the server's private key and your Mac's PSK, so it's as sensitive as the server itself. It's encrypted before it touches your disk, and the key that decrypts it is kept somewhere else too.

### Why `age`

[`age`](https://github.com/FiloSottile/age) is a small, modern file-encryption tool: one key file, no keyring, no configuration, no cipher choices to get wrong. You encrypt to a **recipient** (a public key) and decrypt with the matching **identity** (the private key). Encrypting needs only the public key; reading a backup needs the identity.

Since version 1.4, `age-keygen` creates a **post-quantum hybrid** key by default (ML-KEM-768 combined with X25519). The reason: someone who copies an encrypted file today can keep it and try again once large quantum computers exist ("harvest now, decrypt later"), and a backup holding long-lived keys is exactly that kind of file. Nobody knows when, or whether, that becomes practical. The hybrid key costs nothing here, and it stays as strong as classic X25519 even if the new algorithm turned out to be weak. The catch: files encrypted to such a key can only be decrypted with age **1.4 or newer**. That's one reason the monthly routine keeps `age` updated. (`age-keygen -pq=false` creates a classic key, if you ever need to restore with an older version.)

### One-time setup

```bash
brew install age
```

**[mac]** Installs `age` and `age-keygen`.

```bash
mkdir -p ~/.config/age && age-keygen -o ~/.config/age/vpn-backup.key
```

**[mac]** Creates your backup identity (the private key). `age-keygen` writes the file readable only by you (`-rw-------`) and never overwrites an existing one.

```bash
age-keygen -y ~/.config/age/vpn-backup.key > ~/.config/age/vpn-backup.pub
```

**[mac]** Writes the matching recipient (the public key) to its own file. `backup.sh` encrypts to it. A post-quantum public key is long, about 2,000 characters, so don't be surprised.

**Now store a copy of `vpn-backup.key` in your password manager**, as an attached file or as its text. Without it, every backup is unreadable, and the moment you need one most (your Mac died) is exactly when the copy on the Mac is gone.

### Take a backup

Read [`server/backup.sh`](../server/backup.sh) first: it's short, and it handles your keys.

```bash
./server/backup.sh vpn
```

**[mac]** Runs `tar` on the server (with `sudo`) over the files in the table, streams the archive through SSH straight into `age`, and writes `~/vpn-backups/wg-backup-<date>-<time>.tar.gz.age`. The folder is `700` and the file `600`. Nothing unencrypted is written anywhere. Finally it decrypts the new file in memory and lists its contents, which proves it can be read.

The listing starts with `etc/wireguard/` and its files. Files that don't exist yet are skipped with a note such as `backup.sh: skipping /etc/wg-monitor.env (not on this server)`. That's normal before you've done 6.2 or Part 8, so the same script works at every stage of the course.

**When to run it:** after every change on the server (a peer, a firewall rule, any config file), and once a month in the routine (6.3). A backup is only as current as its date.

```bash
ls -t ~/vpn-backups/wg-backup-*.age | tail -n +2 | xargs rm -v
```

**[mac]** Deletes every backup except the newest. It prints nothing if there was only one. Each extra copy is one more file holding your keys, and after a key rotation ([5.6](05-hardening.md#56-keys-safe-storage-and-rotation)) the older copies hold the keys you just retired. Keep more if you want history, but never keep copies from before your last rotation.

### Where the backup lives

`~/vpn-backups` is on the same Mac as your tunnel and the age identity. That has two consequences:

- **If the Mac is lost, the backup goes with it**, at the moment you need it ([6.4](#if-your-mac-is-lost-or-stolen)). The file is encrypted, so a second copy elsewhere is safe as long as the identity isn't stored next to it: an external drive, or a cloud drive. If you use Time Machine, it probably copies the folder already. The reference setup keeps only the copy in `~/vpn-backups`.
- **The encryption protects copies that leave the Mac, not the Mac itself.** Someone who gets into your Mac while it's unlocked finds both the backup and the identity. FileVault and a short auto-lock time ([5.6](05-hardening.md#storing-configs-safely)) are what protect it there.

### Prove it restores: the restore drill

A backup you've never read back is only a hope. The drill decrypts the newest backup in memory and compares files with the live server byte for byte. It prints only a verdict, never the contents: the files hold private keys.

```bash
f=$(ls -t ~/vpn-backups/wg-backup-*.age | head -1); for p in etc/wireguard/wg0.conf etc/iptables/rules.v4; do if cmp -s <(age -d -i ~/.config/age/vpn-backup.key "$f" | tar -xzOf - "$p") <(ssh vpn sudo cat "/$p"); then echo "same: $p"; else echo "DIFFERENT: $p"; fi; done
```

**[mac]** For each file, `tar -xzOf - <path>` extracts that one file from the decrypted stream to standard output, `ssh vpn sudo cat` reads the live copy, and `cmp -s` compares the two silently. Each `<( )` hands a command's output to `cmp` as if it were a file. Expect `same:` for both. After 6.2, add `etc/wg-monitor.env` to the list.

`DIFFERENT` means the server changed since the backup: run `backup.sh` again. If you didn't change anything, find out what did.

What the drill proves: the backup decrypts with the identity you hold, and it's current. What it doesn't prove: that a rebuild from it works. [6.4](#rebuilding-on-a-new-server) outlines a rebuild, and it wasn't rehearsed on the reference setup.

---

## 6.2 Monitoring

Three questions, three tools:

| Question | Tool | Who starts it |
|---|---|---|
| Is it up right now? | `wg-status.sh` ([3.4](03-mac-client.md#34-a-status-command-on-the-server)) | You ask |
| How much traffic have I used this month? | vnStat | You ask; an hourly check compares it with your allowance |
| Will I hear about it when it breaks? | Healthchecks.io plus two systemd timers | The server reports in |

### Is it up right now?

```bash
ssh vpn 'sudo wg-status.sh'
```

**[mac]** The fastest health check: each peer's last handshake and traffic. If this command answers at all, the tunnel, WireGuard and SSH all work, because the SSH session itself runs through the tunnel.

### How much traffic have I used? (vnStat)

Most VPS plans include a monthly traffic allowance and charge or throttle beyond it. Find three things on your plan page: the **amount**, whether it counts **outbound only or in + out**, and whether the month resets on the **1st or on your billing date**. Plan pages often leave out the last two. The reference plan says only "1 TB included", so the check below counts in + out and resets on the 1st. Being wrong that way means you're warned early, never late.

```bash
sudo apt install -y vnstat jq
```

**[server]** Installs vnStat and `jq`. vnStat is a small daemon that records interface traffic from kernel counters; `jq` is used by the traffic check below. vnStat adds every interface it finds when it first starts and saves every 5 minutes, so "No data" during the first few minutes is normal.

```bash
vnstat -m -i <WAN_IF>
```

**[server]** Monthly totals for the internet-facing interface: `rx` (received), `tx` (sent), `total`, an average rate, and an `estimated` line for the whole month. vnStat's months start on the 1st (`MonthRotate` in `/etc/vnstat.conf` changes that) and follow the server's clock, UTC since 5.4.

Why the **WAN interface** and not `wg0`: every byte you download through the VPN crosses the server twice. It arrives from the website (WAN rx) and leaves again, encrypted, towards your Mac (WAN tx). Your uploads arrive encrypted (WAN rx) and leave towards the internet (WAN tx). So the WAN interface carries all of `wg0`'s traffic in both directions, plus WireGuard's overhead: 60 bytes of outer headers on each packet of up to 1420 bytes, about 4 % on full-size packets. The WAN interface is what your provider sees and bills.

```bash
sudo wg show wg0 transfer
```

**[server]** Per-peer totals since `wg0` last came up. They reset on every restart and reboot; vnStat keeps the history.

### Get told when it breaks (Healthchecks.io)

You can't probe WireGuard from outside to see if it's up: it never answers a packet that isn't from a known key, so a working server and a dead one look the same from outside. So the server reports in instead. [Healthchecks.io](https://healthchecks.io) works as a **dead man's switch**: it expects a ping on a schedule and emails you when one is missing, or when a ping says "fail". All it learns is "alive" or "not" from your server's IP. The free tier is enough for this (check its pricing page for the current limits).

Two small scripts in [`server/monitoring/`](../server/monitoring/), each run by a systemd timer:

| Script | Runs | Sends | Healthchecks emails you when |
|---|---|---|---|
| `wg-healthcheck` | every 5 minutes | a success ping if `wg-quick@wg0` is active and `wg0` exists, otherwise `/fail` | a `/fail` arrives (at once), or no ping arrives for the period plus the grace time (server down, suspended or offline) |
| `wg-traffic-check` | hourly | a success ping below your warning threshold, `/fail` above it, with a message such as `eth0 both this month: 17MB = 0% of 1000 GB (warn at 80%)` | this month's WAN traffic passes the threshold |

Why systemd timers and not a cron line:

- `systemctl list-timers` shows when each check last ran and runs next.
- A failed run (say, `curl` can't connect) shows up in `journalctl -u wg-healthcheck`. With cron, its output would go to local mail, and a VPS usually has no mail system to deliver it.
- `After=wg-quick@wg0.service` in the unit keeps a check from firing while the server is still bringing WireGuard up after a reboot.

Healthchecks emails only on **state changes**. A month above the threshold gives one "down" email, not one per hour, and the first ping below it next month gives one "up" email.

`wg-healthcheck` also has an optional `EXTRA_UNITS` setting: other services that must be active for the VPN to be usable. Leave it empty for now. [Part 8](08-adguard-home.md) adds AdGuard Home to it, because once your Mac uses it for DNS, the VPN is useless without it.

**1. Create two checks.** Sign up at healthchecks.io, create two checks, and copy each one's ping URL (`https://hc-ping.com/` followed by an ID):

| Check | Period | Grace | Its ping ID goes in |
|---|---|---|---|
| `vpn up` | 5 minutes | 10 minutes | `<HEALTHCHECKS_UUID_UP>` |
| `vpn traffic` | 1 hour | 2 hours | `<HEALTHCHECKS_UUID_TRAFFIC>` |

Under **Integrations**, check that email to your address is enabled. With these values, a silent server is reported about 15 minutes after its last ping.

**2. Install the scripts and timers.**

```bash
scp server/monitoring/* vpn:
```

**[mac]** Copies the two scripts, four systemd units and the settings template to your home directory on the server. Then log in with `ssh vpn`: the next commands run there, in that home directory.

```bash
sudo install -m 750 -o root -g root wg-healthcheck wg-traffic-check /usr/local/sbin/
```

**[server]** Installs the scripts as root-only commands.

```bash
sudo install -m 644 -o root -g root wg-healthcheck.service wg-healthcheck.timer wg-traffic-check.service wg-traffic-check.timer /etc/systemd/system/
```

**[server]** Installs the systemd units.

```bash
sudo install -m 600 -o root -g root wg-monitor.env.example /etc/wg-monitor.env && rm wg-healthcheck wg-traffic-check wg-*.service wg-*.timer wg-monitor.env.example
```

**[server]** Creates the settings file, readable by root only, then removes the uploaded copies. The ping URLs are the secret here: anyone who knows one can send fake success pings (hiding an outage) or fake failures.

```bash
sudo nano /etc/wg-monitor.env
```

**[server]** Fill in the two ping IDs, `WAN_IF`, and your allowance in GB (`TRAFFIC_CAP_GB`; 1 TB = `1000`). Set `TRAFFIC_COUNT=tx` only if your provider clearly counts outbound traffic only; otherwise leave `both`. `TRAFFIC_WARN_PCT=80` warns at 80 %.

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now wg-healthcheck.timer wg-traffic-check.timer
```

**[server]** Loads the new units and starts both timers, now and at every boot. You enable the **timers**, not the services: each timer starts its service on schedule.

**3. Run both checks once.**

```bash
sudo systemctl start wg-healthcheck.service wg-traffic-check.service && journalctl -u wg-traffic-check -n 5 -o cat
```

**[server]** Sends the first pings and shows the traffic check's log. Among the lines is its message, such as `eth0 both this month: 17MB = 0% of 1000 GB (warn at 80%)`. Both checks should turn green on healthchecks.io.

```bash
systemctl list-timers 'wg-*'
```

**[server]** Shows each timer's next and last run. Look again after 5 minutes: `LAST` for `wg-healthcheck.timer` should have moved without you doing anything.

### Test the alerts

An alarm you've never seen fire isn't one you can trust: a typo in the email address, a spam folder or a disabled integration all look the same as "everything's fine".

```bash
T=$(sudo mktemp) && sudo sh -c "cat /etc/wg-monitor.env > $T && printf 'WG_IF=wg9\nTRAFFIC_WARN_PCT=0\n' >> $T && WG_MONITOR_ENV=$T /usr/local/sbin/wg-healthcheck && WG_MONITOR_ENV=$T /usr/local/sbin/wg-traffic-check; rm -f $T"
```

**[server]** Runs both scripts once with a temporary copy of the settings that watches a non-existent interface `wg9` and warns at 0 %. Both send `/fail`, **without touching WireGuard**. You should get two "DOWN" emails within a minute or two.

```bash
sudo systemctl start wg-healthcheck.service wg-traffic-check.service
```

**[server]** Sends normal pings again: two "UP" emails, and both checks are green.

### What this doesn't catch

The server can only report what it can see. If something outside it drops UDP 51820, or the Mac's config has a wrong key, the check stays green, because the server never receives the packets it isn't getting. The end-to-end proof is a recent handshake in `wg-status.sh`. In the other direction, expect a short false "DOWN" (and an "UP" five minutes later) when you deliberately stop WireGuard during a change, such as the firewall procedure in 5.2.

Some providers can also alert you themselves (traffic, uptime) from their portal. Look there before building more. Either way, make sure the account's notices reach an inbox you read ([5.7](05-hardening.md#57-your-provider-account)).

---

## 6.3 Maintenance routine

The automation handles the urgent things: security patches, reboots, and alerts when WireGuard stops or traffic nears the allowance. What it can't see:

- non-security updates (5.4 installs only the security pocket),
- a reboot that would fail,
- a backup that no longer matches the server,
- an alert path that quietly broke,
- a payment card about to expire, an OS approaching its end of support.

A short routine covers those. Put it in your calendar now, or it won't happen.

### What runs without you

| What | When | Set up in |
|---|---|---|
| Security updates | daily | [5.4](05-hardening.md#54-automatic-security-updates) |
| Reboot, if an update needs one | at the hour you chose | 5.4 |
| "Is the VPN up?" ping | every 5 minutes; email at once on a failure, or after about 15 minutes of silence | [6.2](#62-monitoring) |
| Traffic against your allowance | hourly | 6.2 |

If none of these emailed you, the server is fine *as far as the automation can tell*.

### Monthly (about 15 minutes)

Run everything from your Mac, with the tunnel on.

**1. Read the health report.** Read [`server/monthly-check.sh`](../server/monthly-check.sh) once first. It changes nothing.

```bash
./server/monthly-check.sh vpn
```

**[mac]** A read-only report, one line per check, each starting with `OK`, `WARN` or `INFO`. On the server: WireGuard and its peers (a live peer without a `### Client` name is flagged), the firewall (exactly 1 MASQUERADE, SSH only on `wg0`, a final REJECT), the last unattended-upgrades run, waiting security updates, a pending reboot or an old running kernel, failed units, disk, the 6.2 timers, this month's traffic, and AdGuard Home if it's installed. On the Mac: that your traffic leaves through the server, the age of the newest backup, and that the age identity is present. Every `WARN` says where to look. The exit code is `1` if there was any `WARN`.

**2. Install all pending updates, not only the security ones.**

```bash
ssh vpn 'sudo systemd-run --wait --collect --unit=apt-monthly --setenv=DEBIAN_FRONTEND=noninteractive --setenv=NEEDRESTART_MODE=a sh -c "apt-get update && apt-get -y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade && apt-get -y -o DPkg::Lock::Timeout=600 autoremove --purge"'
```

**[mac]** Runs the full upgrade as a systemd job on the server and waits for it. It should end with `Finished with result: success`.

```bash
ssh vpn 'sudo journalctl -u apt-monthly --since "-30min" -o cat --no-pager | tail -40'
```

**[mac]** Shows what the job upgraded or removed, or why it failed.

Why it looks like this:

- **Why upgrade by hand at all?** unattended-upgrades installs only the security pocket (5.4). Ordinary bug fixes (`noble-updates` on Ubuntu 24.04), including fixes to systemd, OpenSSH or the WireGuard tools that aren't security fixes, wait for you.
- **Why `full-upgrade` and not `upgrade`?** A fix sometimes needs a *new* package, such as a new kernel package. Plain `upgrade` holds those back.
- **Why a systemd job instead of running apt in your SSH session?** Your session runs through the tunnel. If it drops halfway through `dpkg`, apt gets a hangup signal and packages can be left half-configured, possibly ones you'd need to get back in. A `systemd-run` job belongs to systemd, not to your session, so it finishes either way; `--wait` only watches it. Don't add `-P` (pipe): it ties the job's output, and with it the job, to your connection.
- **Why the extra options?** Nobody can answer a prompt inside the job. `--force-confold` keeps your edited config files instead of asking; `DPkg::Lock::Timeout` waits for the daily apt run to release its lock instead of failing; `NEEDRESTART_MODE=a` lets needrestart restart services that use upgraded libraries without asking. (Ubuntu's default needrestart configuration already leaves networking services out of that.)

If you installed AdGuard Home (Part 8): it isn't an apt package, so neither this step nor unattended-upgrades updates it. When `monthly-check` reports a newer release, update it as [Part 8](08-adguard-home.md#updating-adguard-home) describes.

**3. Reboot now if one is pending.** Skip this if the report said `no reboot pending`.

```bash
ssh vpn 'cat /run/reboot-required.pkgs 2>/dev/null || echo "no reboot needed"'
```

**[mac]** Lists the packages asking for a reboot (usually a kernel or libc), if any.

```bash
ssh vpn 'sudo systemctl reboot'
```

**[mac]** Reboots the server. With a full tunnel your Mac is offline for about a minute (53 seconds on the reference setup), then the tunnel recovers by itself: the Mac sends a new handshake as soon as it has traffic.

```bash
ssh vpn 'uptime -s; systemctl is-active wg-quick@wg0 wg-healthcheck.timer wg-traffic-check.timer'
```

**[mac]** A fresh boot time and three `active` lines mean everything came back. If you did Part 8, add `AdGuardHome` to the list.

Why reboot while you watch, when the automatic reboot would do it tonight? A reboot tests that WireGuard, the firewall and your timers come back *from the files on disk*, not just from what's running now. If one ever doesn't, you want to find out in daylight with time for rescue mode, not at 3 a.m. or when you next need the VPN.

**4. Read the report again.** Run step 1 once more: it should end with `== 0 warning(s)`.

**5. Back up, and keep only the newest backup** ([6.1](#take-a-backup)).

```bash
./server/backup.sh vpn
```

**[mac]** Writes a fresh encrypted backup and lists its contents.

```bash
ls -t ~/vpn-backups/wg-backup-*.age | tail -n +2 | xargs rm -v
```

**[mac]** Deletes the older backups.

**6. Money and mail (in the browser).**

- Your provider's billing page: last month's invoice matches your plan and was paid, with no unexpected lines (extra IPs, storage, a plan change).
- Your email: anything from the provider (maintenance, an abuse report, a price change)? Any Healthchecks emails you hadn't noticed?

**7. Mac tools.**

```bash
brew upgrade age
```

**[mac]** Keeps `age` current: post-quantum backups need 1.4 or newer to decrypt. The WireGuard app updates through the App Store.

### Yearly (about 1.5 hours, together with that month's routine)

**1. Rotate the Mac's key and PSK**, if that's your policy (5.6): follow [Rotating the Mac's key](05-hardening.md#rotating-the-macs-key), then take a fresh backup and delete the older ones.

**2. Test the alerts** with the commands in [Test the alerts](#test-the-alerts), and confirm both a DOWN and an UP email arrive. Also log in to Healthchecks.io once, to be sure the free account is still active and the email address is right.

**3. Run the restore drill** ([6.1](#prove-it-restores-the-restore-drill)), with `etc/wg-monitor.env` added to the list of files. Then check that the age identity is still in your password manager and readable: without it, the backups are useless.

**4. Review:**

- **Peers:** `monthly-check` lists exactly the devices you own.
- **SSH keys:** `ssh vpn 'sudo wc -l /root/.ssh/authorized_keys'` matches the number of keys you expect (5.6).
- **Provider:** the plan's price and traffic terms haven't changed, and the card on file won't expire within the year. An unpaid server is usually suspended and then deleted.
- **The OS:** Ubuntu 24.04 LTS gets standard security updates until around April 2029 (check `ubuntu.com/about/release-cycle`). About a year before that, plan the move to the next LTS on a fresh server, restored from backup ([6.4](#rebuilding-on-a-new-server)). An in-place `do-release-upgrade` that fails halfway leaves you with tunnel-only SSH on a half-upgraded system, and rescue mode as the only way in.
- **AdGuard Home** (if you did Part 8): the dashboard password still works, and the query log retention is still what you want.

### When something happens

| Event | What to do |
|---|---|
| Healthchecks **DOWN** email | Is your tunnel connected? Then start with [Part 7](07-troubleshooting.md). If SSH is dead too: check the server's status and power in your provider's portal, then [rescue mode](#rescue-mode). |
| Traffic warning email | `ssh vpn 'vnstat -d -i <WAN_IF>'` shows the traffic per day: find what used it before the month runs out. |
| You changed anything on the server | `./server/backup.sh vpn`, then delete the older backup. |
| Your Mac is lost or stolen | [6.4](#if-your-mac-is-lost-or-stolen), the same day. |
| Your bank issues a new card | Update it in the provider's portal the same day. |
| An email from the provider about maintenance or abuse | Read it the same day. An abuse report about your VPN's IP means someone used your tunnel, or your keys leaked: rotate them (5.6). |
| The server's IP changed | [6.4](#if-the-servers-ip-changes) |

---

## 6.4 Recovery

| Situation | Way back | Rehearsed on the reference setup? |
|---|---|---|
| A firewall or WireGuard change cut you off | The revert timer you armed ([5.2](05-hardening.md#step-3-change-the-firewall-safely)); without one, rescue mode | The revert timer, yes; rescue mode, no |
| Your Mac is lost or stolen | Rescue mode | No |
| The server is gone (deleted, unpaid, disk failure) or you're moving to a new one | A new server, restored from backup | No: only the restore drill (6.1) was run |
| The server's IP changed | Edit one line on the Mac | Not needed |

Read the untested sections once now, while nothing is broken, together with your provider's rescue-mode docs. A procedure you first read during an outage takes three times as long.

### Rescue mode

> **Not rehearsed on the reference setup.** Rescue mode was located in the portal but never booted.

Rescue mode boots a temporary Linux system on your server, with the server's own disk attached but not running. You log in to *that* system (on Cherry Servers, with an SSH key from your account or a generated password), so it doesn't depend on WireGuard, your firewall or your SSH settings. With the tunnel down, the Mac reaches the server's public IP directly. You're usually root there, so the commands below have no `sudo`. Then:

```bash
lsblk -f
```

**[server, rescue mode]** Lists the disks and their filesystems. Your server's root filesystem is usually the largest `ext4` partition on its disk. The rescue system's own disk is a separate one, often much smaller.

```bash
mount /dev/<ROOT_PARTITION> /mnt
```

**[server, rescue mode]** Mounts your server's root filesystem at `/mnt`. Replace `<ROOT_PARTITION>` with the name from `lsblk`, such as `vda1`. Your files are now under `/mnt/etc/...`, `/mnt/root/...`.

Fix what broke, for example:

- A bad `wg0.conf`: copy back a `wg0.conf.bak` if one is there, or correct the file.
- A bad firewall: remove `-i wg0` from the SSH rule in `/mnt/etc/iptables/rules.v4` (and `rules.v6`) to open SSH publicly for one boot. Put it back with the safe procedure (5.2) as soon as you're in.

```bash
umount /mnt
```

**[server, rescue mode]** Unmounts the disk cleanly. Then leave rescue mode in the portal so the server boots from its own disk, and check: `wg-quick@wg0` active, MASQUERADE count `1`.

### If your Mac is lost or stolen

> **Not rehearsed on the reference setup.** The steps combine rescue mode (above) with the key changes from [5.6](05-hardening.md#56-keys-safe-storage-and-rotation).

Your Mac was your only WireGuard peer and holds your only SSH key, and SSH works only through the tunnel. So nobody gets in through SSH any more, you included, while whoever has the Mac still holds a working WireGuard key. Act the same day:

1. **On the new Mac:** install the WireGuard app and create a new SSH key ([2.2](02-server-setup.md#22-create-an-ssh-key-on-your-mac)). In the app, **Add Empty Tunnel…** creates a WireGuard key pair. Name the tunnel `wg-vpn` and copy its **Public key**.
2. **Boot rescue mode** and mount the disk (above).
3. **Replace the WireGuard key.** In `/mnt/etc/wireguard/wg0.conf`, in the `### Client mac` block, set `PublicKey` to the new Mac's public key and delete the `PresharedKey` line: the old PSK was on the stolen Mac. Put the new public key in `/mnt/etc/wireguard/clients/mac.pub`, and delete `clients/mac.psk`. A peer without a PSK still gets WireGuard's full encryption; the PSK is an extra symmetric layer against future quantum attacks ([Part 1.4](01-how-vpns-work.md#14-how-wireguard-works)), and you add a new one in step 6.
4. **Replace the SSH key.** In `/mnt/root/.ssh/authorized_keys`, replace the old Mac's line with the new Mac's `~/.ssh/vpn_ed25519.pub`.
5. **Boot normally and connect.** Complete the `wg-vpn` tunnel config as in [5.6, step 3](05-hardening.md#rotating-the-macs-key), with `Address = 10.8.0.2/32` and no `PresharedKey` line, activate it, and check `ssh vpn`.
6. **Restore a PSK** by doing the Mac-key rotation from 5.6 once. It adds a new peer with a fresh PSK alongside the working one, so you can't lock yourself out.
7. **Think about what else was on the Mac.** If the thief may have got in while it was unlocked (no FileVault, or stolen open), assume they have the backups *and* the age identity (6.1), so the server's private key is exposed too. Rotate it ([5.6](05-hardening.md#rotating-the-server-key)), create a new age identity, and replace every backup copy kept elsewhere. Either way, take a fresh backup: the old ones were on the lost Mac.

### Rebuilding on a new server

> **Not rehearsed on the reference setup.** Only the restore drill (6.1) was run. These steps follow from what's in the backup and from Parts 2 and 5. Check each result before moving on.

When: the server was deleted (an unpaid invoice, a provider problem), its disk failed, or you're moving to the next Ubuntu LTS. **Not** after a compromise: then don't restore the old server key. Build fresh from Part 2 with new keys, and use the backup only as a reference.

Restoring the server's private key is what makes this cheap: the Mac's config stays valid, and only its `Endpoint` changes.

1. **Rent a new server and log in** as in [2.1–2.4](02-server-setup.md#21-choose-a-vps), giving it the same SSH public key. In `~/.ssh/config`, point `HostName` of `vpn-public` (add the block back if you deleted it in 5.2) and `HostKeyAlias` of `vpn` at the new IP. Keep the tunnel off while you use `vpn-public` ([4.3](04-verify.md#43-routing-and-dns-on-the-mac)).
2. **Install the packages and set the clock:**

   ```bash
   ssh vpn-public 'sudo apt-get update && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard iptables-persistent fail2ban vnstat jq && sudo timedatectl set-timezone Etc/UTC'
   ```

   **[mac]** Installs everything the restored files expect, and sets UTC (5.4), which isn't a file in the backup.

3. **Restore every file from the backup:**

   ```bash
   age -d -i ~/.config/age/vpn-backup.key ~/vpn-backups/<BACKUP_FILE> | ssh vpn-public 'sudo tar -xzf - -C /'
   ```

   **[mac]** Decrypts the backup on the Mac and unpacks it over `/` on the new server, as root, with the original owners and permissions. Files are only written, not loaded: the running firewall still allows public SSH until you reboot.

4. **Check the interface name.** `ssh vpn-public 'grep -o -- "-o [a-z0-9]*" /etc/wireguard/wg0.conf | sort -u; ip -o -4 route show to default'` shows the name in `wg0.conf` and the new server's real `<WAN_IF>`. If they differ, change it in `wg0.conf` and in `WAN_IF=` in `/etc/wg-monitor.env`. WireGuard isn't running yet, so editing in place is safe. (The rules files contain no interface name apart from `wg0`.)
5. **Enable the services and check SSH's config:**

   ```bash
   ssh vpn-public 'sudo systemctl daemon-reload && sudo systemctl enable wg-quick@wg0 wg-healthcheck.timer wg-traffic-check.timer && sudo sshd -t && echo ready'
   ```

   **[mac]** Restored unit files aren't enabled by themselves. `sshd -t` checks the restored SSH drop-in before the reboot makes it live. It must print `ready`.

6. **If you used Part 8,** reinstall AdGuard Home's program as [Part 8](08-adguard-home.md#reinstalling-after-a-rebuild) describes. The backup holds only its configuration.
7. **Point the Mac at the new server:** in the app, select `wg-vpn` → **Edit**, set `Endpoint = <SERVER_PUBLIC_IP>:51820` with the new IP, and **Save**.
8. **Reboot**, so everything loads from disk exactly as it would on any later boot: `ssh vpn-public 'sudo systemctl reboot'`. Then activate the tunnel and check `ssh vpn`. Public SSH is now closed again.
9. **Verify:** run the [Part 5 checkpoint](05-hardening.md#checkpoint) command and `./server/monthly-check.sh vpn`. Then take a fresh backup, and delete the old server at the provider if it still exists: its disk holds your keys.

### If the server's IP changes

The Mac's `Endpoint` holds the server's IP, so edit that one line (`wg-vpn` → **Edit** → `Endpoint`). How long an IP stays yours depends on the provider: usually for as long as the server exists, including reboots, but not after you delete it. Some providers sell a reserved or floating IP that you can move to a new server. A DNS name in `Endpoint` is the other option, but the WireGuard app resolves it only when the tunnel starts. With a single Mac, editing one line is simpler.

---

## Checkpoint

You now have:

- An age-encrypted backup in `~/vpn-backups`, the identity in your password manager, and a restore drill that printed `same`.
- An email when WireGuard stops, when the server goes silent, or when traffic passes 80 % of your allowance, and you've seen the test alerts arrive.
- Monthly traffic figures from vnStat.
- A monthly and yearly routine in your calendar, run once, including a reboot you watched come back.
- A recovery plan for a broken change, a lost Mac and a dead server, read through once.

Prove it from your Mac:

```bash
./server/monthly-check.sh vpn; echo "exit=$?"
```

**[mac]** Should end with `== 0 warning(s)` and `exit=0`: WireGuard, firewall, updates, both timers with a successful last run, and on the Mac a backup younger than 35 days and the age identity in place.

[Part 7](07-troubleshooting.md) is the reference for when something does break: a symptom table, the diagnostic tools, and two failures you simulate safely to see what they look like.

### Self-test (answers in [answers.md](answers.md#part-6))

1. You rebuild the server on a new IP from your backup. Your Mac connects after you edit only `Endpoint`. Which restored files made that possible, and why would restoring them be wrong after a compromise?
2. Why does the server push a ping to Healthchecks.io instead of Healthchecks probing UDP 51820 from outside?
3. Your plan counts outbound traffic only. You download 10 GB through the VPN. Roughly how much outbound traffic does the provider see, and why is it not 0?
4. Why does the monthly full upgrade run as a `systemd-run` job instead of directly in your SSH session?
5. Your Mac is stolen while unlocked. Part 5 says the server key never lived on the Mac. Why do you rotate it anyway once you keep backups as in 6.1?

[← Part 5](05-hardening.md) · [Course home](../README.md) · [Next: Part 7, troubleshooting →](07-troubleshooting.md)
