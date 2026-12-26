# Part 5: Hardening

[← Part 4](04-verify.md) · [Course home](../README.md) · [Next: Part 6, operations →](06-operations.md)

**What you'll do:** reduce the ways into your server to two: WireGuard's UDP port, and SSH with a key, reachable only through the tunnel. Then add fail2ban, automatic security updates and a forwarding rule that keeps tunnel traffic away from your provider's private networks, and decide how you store and rotate keys.

**Time:** about 1 hour.

**You need:** the working `wg-vpn` tunnel from [Part 3](03-mac-client.md), checked in [Part 4](04-verify.md); `ssh vpn` working; and you know where your provider's **rescue mode** or **web console** is ([2.3](02-server-setup.md#23-rent-the-server)). This part changes how you reach the server, so start it with fresh eyes.

Whoever controls your VPN server can see the metadata of all your traffic, and can use its IP address as if they were you. Hardening here means few ways in, each of them strong; updates that install themselves; and secrets stored carefully.

**Two habits for this part:**

- **SSH changes:** keep your current SSH session open and test with a **second** one. If the second fails, fix the problem from the first.
- **Firewall and WireGuard changes:** once SSH runs through the tunnel, stopping WireGuard cuts every session at once, so an open session is no safety net. Arm an automatic **revert timer** first, every time.

## Contents

- [5.1 SSH: keys only](#51-ssh-keys-only)
- [5.2 SSH only through the tunnel](#52-ssh-only-through-the-tunnel)
- [5.3 fail2ban](#53-fail2ban)
- [5.4 Automatic security updates](#54-automatic-security-updates)
- [5.5 Least-privilege forwarding](#55-least-privilege-forwarding)
- [5.6 Keys: safe storage and rotation](#56-keys-safe-storage-and-rotation)
- [5.7 Your provider account](#57-your-provider-account)
- [Checkpoint](#checkpoint)

---

## 5.1 SSH: keys only

A password can be guessed, phished or reused from another site's leak. A key can only be stolen from your Mac. So the goal is: SSH accepts keys and nothing else, and limits how many tries a client gets.

### Look first

```bash
sudo sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|pubkeyauthentication|maxauthtries|x11forwarding)'
```

**[server]** Prints the values sshd **actually uses** after reading every config file. Don't trust what a single file says: trust this.

```bash
sudo grep -r . /etc/ssh/sshd_config.d/
```

**[server]** Shows every drop-in file and its contents, prefixed with the file name.

### How sshd config files combine (the trap)

`/etc/ssh/sshd_config` starts with `Include /etc/ssh/sshd_config.d/*.conf`. Those files are read in **alphabetical order**, and for most options **the first value sshd reads wins**. Later values for the same option are silently ignored.

Provider images often ship their own drop-ins. On the reference setup (Cherry Servers), there were two:

| File | Sets |
|---|---|
| `50-cloud-init.conf` | `PasswordAuthentication yes` |
| `60-cloudimg-settings.conf` | `PasswordAuthentication no` |

`50-` is read first, so **passwords were on**, even though a file saying "no" was right there. A hardening file named `99-hardening.conf` would be ignored for the same reason. Name yours so it sorts first: `10-hardening.conf`.

### Write the drop-in

```bash
sudo tee /etc/ssh/sshd_config.d/10-hardening.conf > /dev/null <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
MaxAuthTries 3
X11Forwarding no
EOF
```

**[server]** Creates a drop-in that is read before any provider file.

| Line | Why |
|---|---|
| `PasswordAuthentication no` | No password logins over SSH. |
| `KbdInteractiveAuthentication no` | Closes the other password-style method (PAM prompts), which would otherwise still ask for a password. |
| `PermitRootLogin prohibit-password` | Root may log in, but **only with a key**. `sshd -T` shows this as `without-password`, the older name for the same setting. |
| `PubkeyAuthentication yes` | Keys allowed: the default, stated explicitly. |
| `MaxAuthTries 3` | A client may try three keys per connection. This is why `IdentitiesOnly yes` in your SSH config ([2.4](02-server-setup.md#24-first-login-and-updates)) matters: without it, an agent holding several keys could use up the three tries before offering the right one. |
| `X11Forwarding no` | No graphical forwarding: a feature you don't need is one less thing to go wrong. |

**Root with a key, or a sudo user?** This course logs in as root with a key, because that's what the provider set up. A separate user with `sudo` and `PermitRootLogin no` adds a second barrier (the sudo password, if you require one) and a per-person audit trail. It's worth doing when several people administer a server. For a single-admin VPN with key-only login, the gain is small. The reference setup kept root with a key.

```bash
sudo sshd -t && echo "config OK"
```

**[server]** Checks the configuration. It prints errors and returns non-zero if anything is wrong. Never restart sshd on a config that fails this test.

```bash
sudo systemctl restart ssh
```

**[server]** Restarts the SSH service so new connections use the new settings. Your current session stays open.

> **Ubuntu 24.04 note.** SSH is socket-activated (`ssh.socket` listens and starts `ssh.service`). Option changes like these only need `systemctl restart ssh`. Changing the **port** or listen address is different: a systemd generator turns those settings into socket configuration, so you'd run `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`.

### Test with a second session

```bash
ssh vpn 'echo second session OK'
```

**[mac, new Terminal window]** Proves that a fresh connection still gets in with your key.

```bash
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password vpn
```

**[mac]** Tries to log in with a password. It must fail at once with `Permission denied (publickey).`: the server no longer even offers password login.

```bash
sudo sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|maxauthtries) '
```

**[server]** Shows the effective values: `passwordauthentication no`, `kbdinteractiveauthentication no`, `permitrootlogin without-password`, `maxauthtries 3`.

---

## 5.2 SSH only through the tunnel

Right now, TCP 22 is open to the whole internet. Bots will find it within minutes and try passwords all day. Key-only login makes them harmless, but every exposed service is a bet that it has no bug. The options, from weakest to strongest:

| Option | How | Trade-off |
|---|---|---|
| Change the port | `Port 2222` | Fewer log entries from bots. No real security gain: a port scan finds it. |
| Allow only your home IP | `-s <YOUR_HOME_IP>/32` on the SSH rule | Home IPs often change, many are behind CGNAT (shared with strangers), and you're locked out when travelling. |
| **SSH only through WireGuard** | Accept TCP 22 only on `wg0` | Port 22 is closed to the internet. You need the tunnel up to administer the server, so you need a recovery path. |

This course uses the third. It's stronger than it looks: a packet can only arrive on `wg0` with source `10.8.0.2` if it was encrypted with your Mac's private key (cryptokey routing, [Part 1.4](01-how-vpns-work.md#14-how-wireguard-works)). So "SSH only on `wg0`" means "SSH only for holders of a WireGuard key you listed", and *then* the SSH key on top.

### Step 1: Check SSH through the tunnel

```bash
ssh vpn 'hostname'
```

**[mac, tunnel on]** Connects to `10.8.0.1` through the tunnel. Today's SSH rule accepts port 22 on every interface, `wg0` included, so this already works.

Remember what [Part 4.3](04-verify.md#43-routing-and-dns-on-the-mac) showed: with the tunnel on, the Mac sends traffic to `<SERVER_PUBLIC_IP>` **through the tunnel** too. So `ssh vpn-public` also arrives on `wg0` right now. Two consequences:

- Stopping WireGuard on the server cuts off **both** aliases at once.
- With the tunnel on, the public IP can't show you what the internet sees. The test at the end switches the tunnel off.

### Step 2: Know your way back in

If WireGuard ever breaks after this change, SSH is gone. Your ways back:

1. **The revert timer** you arm in Step 3 undoes this change by itself after five minutes.
2. **Rescue mode**, if your provider has one: it boots a temporary Linux system with your server's disk attached. You mount the disk, fix the file that broke things (`/etc/iptables/rules.v4`, `/etc/wireguard/wg0.conf`), and boot normally again. It doesn't need SSH on your server or any password on it. On Cherry Servers it's under the server's **Actions → Rescue mode**, with login by an SSH key from your account or a generated password. On the reference setup it was located but never booted, so these steps weren't rehearsed: read your provider's docs once now, while nothing is broken.
3. **A web console**, if that's what your provider offers instead. It's a local login, so it needs a **password**, and root has none if you only ever used keys. If the console is your only fallback, set one now with `sudo passwd root` and store it in your password manager. SSH still refuses it (5.1).

### Step 3: Change the firewall safely

This is the full procedure for any change that reloads the firewall. You'll reuse it in Part 8.

Why it has this shape:

- `iptables-restore` replaces the whole filter table, which also deletes WireGuard's PostUp FORWARD rules. So the reload must run as **stop WireGuard → restore → start WireGuard**, letting PostDown and PostUp manage their own rules ([2.7](02-server-setup.md#changing-things-later)).
- Your SSH session runs through the tunnel. It freezes the moment WireGuard stops, and the command typed in it may never finish. So the stop → restore → start runs as a **job on the server** (`systemd-run`), which completes whatever happens to your session.
- If the new rules lock you out, a **revert timer** restores the old ones without you.

```bash
sudo cp -p /etc/iptables/rules.v4 /etc/iptables/rules.v4.bak && sudo cp -p /etc/iptables/rules.v6 /etc/iptables/rules.v6.bak
```

**[server]** Saves the current rules as the rollback target.

```bash
sudo sed -i 's/^-A INPUT -p tcp -m conntrack --ctstate NEW -m tcp --dport 22 -j ACCEPT$/-A INPUT -i wg0 -p tcp -m conntrack --ctstate NEW -m tcp --dport 22 -j ACCEPT/' /etc/iptables/rules.v4 /etc/iptables/rules.v6
```

**[server]** Adds `-i wg0` to the SSH rule in **both** files: new SSH connections are accepted only if they arrive on the tunnel interface. IPv6 matters too: without the change in `rules.v6`, SSH would stay open on any IPv6 address the server has or gets later.

```bash
sudo grep -n 'dport 22' /etc/iptables/rules.v4 /etc/iptables/rules.v6
```

**[server]** Must show one line per file, each containing `-i wg0`. If a file shows the old line, your rule differs from Part 2's: edit it with `sudo nano`.

The rule works even at boot, before `wg0` exists: iptables compares interface names when each packet arrives, not when the rule is loaded.

```bash
sudo sh -c 'iptables-restore --test < /etc/iptables/rules.v4 && ip6tables-restore --test < /etc/iptables/rules.v6' && echo "syntax OK"
```

**[server]** Parses both files without loading them.

```bash
sudo systemd-run --unit=fw-revert --on-active=5min sh -c 'systemctl stop wg-quick@wg0; cp -p /etc/iptables/rules.v4.bak /etc/iptables/rules.v4; cp -p /etc/iptables/rules.v6.bak /etc/iptables/rules.v6; iptables-restore < /etc/iptables/rules.v4; ip6tables-restore < /etc/iptables/rules.v6; systemctl start wg-quick@wg0'
```

**[server]** The safety net: in five minutes, the server puts the old files back and reloads them, with WireGuard stopped around the reload, unless you cancel it.

> If `systemd-run` says the unit already exists (a leftover from an earlier timer that fired), clear it with `sudo systemctl reset-failed fw-revert` and run the command again.

```bash
sudo systemd-run --unit=fw-apply sh -c 'systemctl stop wg-quick@wg0; iptables-restore < /etc/iptables/rules.v4; ip6tables-restore < /etc/iptables/rules.v6; systemctl start wg-quick@wg0'
```

**[server]** Stops WireGuard, loads the new rules, starts WireGuard again, as a background job. Your session freezes when WireGuard stops. It may recover by itself a few seconds later; if not, close it and reconnect after 10–15 seconds.

```bash
ssh vpn 'echo via tunnel OK'
```

**[mac, new Terminal window]** A **new** connection through the tunnel must work. If it doesn't, wait for the revert timer, then look for the mistake.

```bash
sudo iptables -S INPUT | grep -- '--dport 22'; sudo ip6tables -S INPUT | grep -- '--dport 22'; sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE
```

**[server]** Shows the live SSH rules, both with `-i wg0`, then counts the NAT rules: it must print `1`.

```bash
sudo systemctl stop fw-revert.timer
```

**[server]** Cancels the rollback. Do this only after the new-connection test passed.

### Step 4: Test from outside

Switch the tunnel off, so your Mac reaches the server's public IP over the normal internet:

```bash
scutil --nc stop wg-vpn
```

**[mac]** Disconnects the `wg-vpn` tunnel, the same as clicking **Deactivate** in the app.

```bash
nc -vz -G 5 <SERVER_PUBLIC_IP> 22
```

**[mac, tunnel off]** Tries to open TCP 22 from the internet. It must fail with `Connection refused`. That's the final REJECT rule answering with an ICMP error, which macOS reports as "refused". A `succeeded` means the SSH rule still accepts the public interface: check Step 3.

```bash
scutil --nc start wg-vpn
```

**[mac]** Reconnects the tunnel. Wait a few seconds before using `ssh vpn`.

### Step 5: Tidy up

```bash
sudo rm -f /etc/iptables/rules.v4.bak /etc/iptables/rules.v6.bak /etc/iptables/rules.v4.orig /etc/iptables/rules.v6.orig
```

**[server]** Deletes the rollback copies from this step and the `.orig` files from Part 2. They hold no secrets, but stale rule files invite mistakes later.

From now on, use only `ssh vpn`. The `vpn-public` alias no longer has a purpose: with the tunnel on it travels through the tunnel anyway, and with the tunnel off it's refused. You can delete its block from `~/.ssh/config`.

---

## 5.3 fail2ban

fail2ban reads log files, counts authentication failures per IP address, and bans addresses that fail too often by adding firewall rules. With SSH reachable only through the tunnel, no stranger can even reach sshd, so here fail2ban is **defence in depth**. It matters most if you ever open SSH publicly again, deliberately or by mistake.

```bash
sudo apt install -y fail2ban
```

**[server]** Installs fail2ban. Note that installing it **starts it immediately** with default settings.

```bash
sudo tee /etc/fail2ban/jail.local > /dev/null <<'EOF'
[DEFAULT]
# Bans live in fail2ban's own nftables table, so reloading rules.v4 with iptables-restore doesn't remove them.
banaction          = nftables-multiport
banaction_allports = nftables-allports
# Never ban localhost or our own WireGuard clients (SSH is only reachable through the tunnel).
ignoreip           = 127.0.0.1/8 ::1 10.8.0.0/24

[sshd]
enabled  = true
backend  = systemd
maxretry = 5
findtime = 10m
bantime  = 1h
EOF
```

**[server]** Enables the SSH jail, reading sshd's messages from the systemd journal: 5 failures within 10 minutes means a 1-hour ban. `jail.local` overrides the packaged `jail.conf`, which package updates may replace.

Why the two `[DEFAULT]` settings:

- **`banaction = nftables-...`:** bans go into a separate nftables table (`inet f2b-table`), not into your INPUT chain. You reload `rules.v4` with `iptables-restore`, which replaces the whole filter table. A fail2ban chain inside INPUT would silently disappear with it, and bans would stop working until fail2ban restarted. A separate table isn't touched. (Ubuntu's `jail.d/defaults-debian.conf` already picks nftables; setting it here makes the choice explicit.)
- **`ignoreip ... 10.8.0.0/24`:** after 5.2, the only addresses that can fail an SSH login are your own devices. Without this line, a few failed attempts from your Mac (a wrong key, a typo in an alias) would ban `10.8.0.2` from SSH for an hour: a self-inflicted lockout. Public addresses are still banned as normal.

```bash
sudo systemctl enable fail2ban && sudo systemctl restart fail2ban
```

**[server]** Enables fail2ban at boot and **restarts** it so it reads `jail.local`. `enable --now` isn't enough here: the service is already running since the install, and `--now` doesn't restart a running service, so your settings would only apply after the next reboot.

```bash
sudo fail2ban-client status sshd
```

**[server]** Shows the jail's counters and the banned list. `Journal matches: _SYSTEMD_UNIT=sshd.service + _COMM=sshd` is normal: on Ubuntu 24.04 the unit is called `ssh.service`, and the jail still works because it also matches the `sshd` process name.

```bash
sudo fail2ban-client get sshd ignoreip && sudo fail2ban-client get sshd actions
```

**[server]** Confirms your settings are live: the ignore list must include `10.8.0.0/24`, and the action must be `nftables-multiport`. If it says "No IP address/network is ignored", fail2ban is still running with the defaults: restart it.

```bash
sudo fail2ban-regex systemd-journal sshd | grep -E '^(Lines|Failregex):'
```

**[server]** Runs the jail's patterns against the SSH messages already in the journal. The password test from 5.1 should appear as at least one `matched` line: proof that fail2ban recognizes a failure. (It wasn't banned, and won't be: `10.8.0.2` is on the ignore list.)

The nftables table appears only after the first ban (`sudo nft list table inet f2b-table`), so don't worry if it doesn't exist yet. If the service ever fails to start, `journalctl -u fail2ban -n 50` shows why.

---

## 5.4 Automatic security updates

Most real-world compromises use known bugs that have a patch nobody installed. Ubuntu's `unattended-upgrades` installs security updates every day. Check it's on, and decide about reboots: a new kernel only runs after one.

```bash
cat /etc/apt/apt.conf.d/20auto-upgrades
```

**[server]** Should show `APT::Periodic::Update-Package-Lists "1";` and `APT::Periodic::Unattended-Upgrade "1";`. If the file is missing, run `sudo dpkg-reconfigure -plow unattended-upgrades` and answer Yes.

### Set the clock to UTC first

The reboot time below is in the server's **local** time, so check what that is.

```bash
timedatectl | grep 'Time zone'
```

**[server]** Shows the server's timezone. Images differ: the reference Cherry Servers VPS came set to `Europe/Vilnius` (UTC+2, with daylight saving time).

```bash
sudo timedatectl set-timezone Etc/UTC
```

**[server]** Sets the clock to UTC. UTC has no daylight saving time, so the reboot hour doesn't shift twice a year, and server logs line up with other systems' logs.

### Allow automatic reboots at night

```bash
sudo tee /etc/apt/apt.conf.d/52unattended-reboot > /dev/null <<'EOF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "03:00";
EOF
```

**[server]** Lets unattended-upgrades reboot when an update requires it, at the time given, in server time (now UTC). `03:00` is only an example: pick an hour when you're asleep and convert it to UTC. For instance, at UTC+6, 03:00 local is `21:00` UTC. The VPN is down for about a minute; the Mac reconnects by itself.

The reboot only happens when an update created `/var/run/reboot-required`, typically a new kernel. Without automatic reboots, the patched kernel would sit on disk while the vulnerable one keeps running.

```bash
apt-config dump | grep -E 'Automatic-Reboot|APT::Periodic::Unattended-Upgrade |Allowed-Origins::'
```

**[server]** Shows the settings apt actually uses after reading every file in `apt.conf.d`: your two reboot lines, and the origins unattended-upgrades installs from.

The default origins are `noble` (the release as shipped, which doesn't change any more) and `noble-security`, plus the ESM pockets, which only deliver if you've enabled Ubuntu Pro. **`noble-updates`, the non-security bug fixes, isn't in the list**, so those wait for you: the monthly routine in [Part 6.3](06-operations.md#63-maintenance-routine) runs a full upgrade by hand.

```bash
sudo unattended-upgrade --dry-run --debug 2>&1 | tail -20
```

**[server]** Simulates a run and shows what it would do, which also proves the configuration parses.

```bash
systemctl list-timers apt-daily.timer apt-daily-upgrade.timer
```

**[server]** Shows when the daily "update the package lists" and "install upgrades" timers fire next. Both run once a day at a randomized time.

Ubuntu 24.04 LTS gets standard security updates until 2029, so there's no pressure to upgrade the release. When the time comes, a fresh server with your config restored from backup ([Part 6](06-operations.md)) is cleaner than an in-place upgrade.

---

## 5.5 Least-privilege forwarding

### Target state

- **INPUT:** established/related, loopback, ICMP, SSH **only on `wg0`**, UDP 51820, then REJECT. Done in 5.2.
- **FORWARD:** only `wg0 → <WAN_IF>` and its replies, **minus private destinations** (this section), then REJECT.
- **A cloud firewall, if your provider has one:** only UDP 51820 inbound, plus the provider's default ICMP (keep "fragmentation needed", type 3 code 4: Path MTU Discovery depends on it). TCP 22 can go now, since SSH no longer uses the public interface. Outbound stays "all": your Mac needs to reach any site.

### Close the gap in FORWARD

The rule `-i wg0 -o <WAN_IF> -j ACCEPT` lets the tunnel reach **anything** out of the WAN interface: not only the internet, but also whatever your provider runs on networks your VM can reach:

- A **metadata service** at `169.254.169.254`. Many large clouds run one. It describes the VM and, on some platforms, hands out credentials for the instance's cloud identity. Other link-local `169.254.0.0/16` services may exist too.
- The provider's **private networks**: the WAN gateway's subnet, a private network between your servers, management addresses. These usually sit in RFC 1918 space (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), sometimes in the carrier-grade NAT range `100.64.0.0/10`.

Your Mac is your own device, but if it's ever compromised, it shouldn't be able to use your server as a stepping stone into those networks. Providers rarely document every internal range, so instead of guessing, reject **all** private, CGNAT and link-local destinations coming from the tunnel. A personal VPN never needs to reach them through the server.

Look at what your VM can see first:

```bash
ip -4 addr show && ip -4 route
```

**[server]** Lists the VM's IPv4 addresses and routes. Note `<WAN_IF>`, its gateway, and any **second interface**: a provider's private network often shows up as one.

```bash
curl -s -m 3 http://169.254.169.254/ ; echo " exit=$?"
```

**[server]** Asks the usual metadata address. Output with `exit=0` means a metadata service answers; `exit=28` (timeout) or `exit=7` (refused) means nothing answers there. The new rule covers the range either way.

> **What it looked like on the reference setup.** On the Cherry Servers VPS, the public IP sits directly on `eth0` with an on-link gateway, `192.168.0.1`. A second interface, `ens4`, has an address in a `10.x.x.x/24` range (probably the provider's private network), and nothing answered at `169.254.169.254`. On a cloud with 1:1 NAT ([2.4](02-server-setup.md#find-the-internet-facing-interface)), `<WAN_IF>` itself has a private address and the metadata service usually answers. Different layouts, same rule.

The rule is one line each for PostUp and PostDown. `iptables` expands a comma-separated `-d` list into one rule per range:

```ini
PostUp = iptables -I FORWARD 1 -i %i -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16 -j REJECT --reject-with icmp-admin-prohibited
PostDown = iptables -D FORWARD -i %i -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16 -j REJECT --reject-with icmp-admin-prohibited
```

Why it's written this way:

- **It goes after the existing PostUp lines.** Each `-I FORWARD 1` inserts at the top, so the last rule inserted is checked first. Inserted last, the REJECTs sit above the `wg0 → <WAN_IF>` ACCEPT. The PostDown line goes after the existing PostDown lines.
- **No `-o`.** It matches whichever interface the packet would leave by: the WAN and any private interface. A second interface is already blocked by the final REJECT, because the ACCEPT says `-o <WAN_IF>`. The rule states the intent anyway, and still holds if someone loosens the ACCEPT later.
- **`icmp-admin-prohibited`** sends ICMP type 3 code 13. The final FORWARD REJECT sends code 10 (`icmp-host-prohibited`). The different codes tell you, on the Mac, *which* rule refused a packet.
- **`10.0.0.0/8` contains the tunnel range `10.8.0.0/24`.** So client-to-client traffic through the server is refused here too (it already was: there's no `-i wg0 -o wg0` ACCEPT). Traffic *to* the server's own `10.8.0.1`, such as SSH, goes through INPUT, not FORWARD, so it isn't affected.
- **Only forwarded tunnel traffic is affected.** The server's own traffic (the OUTPUT chain) is untouched.

### Apply it safely

Two traps, both from [2.7](02-server-setup.md#changing-things-later):

1. **`wg-quick down` reads the config file as it is on disk *now*.** After an in-place edit, the "down" half of a restart runs the **new** PostDown. Its `iptables -D` for the REJECTs fails, because they were never added, and `wg-quick` stops at the first failing hook. Here the new line is last, so nothing important would be skipped, but with any other line order the MASQUERADE delete would be skipped and the "up" half would add a duplicate. The rule stays: **stop with the old file, swap, start with the new one.**
2. **A typo in PostUp makes `wg-quick up` fail, and it removes `wg0`.** Since 5.2, that's a lockout. So arm a timer that puts the old file back.

And, as in 5.2, the stop → swap → start runs as a job on the server, because your session dies when WireGuard stops.

```bash
sudo cp -p /etc/wireguard/wg0.conf /etc/wireguard/wg0.conf.bak && sudo cp -p /etc/wireguard/wg0.conf /etc/wireguard/wg0.conf.new
```

**[server]** Keeps the current config as the rollback target and makes a working copy. `-p` keeps mode `600`: both files hold the server's private key.

```bash
sudo nano /etc/wireguard/wg0.conf.new
```

**[server]** Add the PostUp line after the last existing `PostUp`, and the PostDown line after the last existing `PostDown`.

```bash
sudo grep -n '^Post' /etc/wireguard/wg0.conf.new
```

**[server]** Shows the hooks in file order: four PostUp lines, the REJECT last, then four PostDown lines, the REJECT last. The REJECT PostDown must be identical to its PostUp except `-I FORWARD 1` → `-D FORWARD`.

```bash
sudo systemd-run --unit=wg-revert --on-active=5min sh -c 'systemctl stop wg-quick@wg0; cp -p /etc/wireguard/wg0.conf.bak /etc/wireguard/wg0.conf; systemctl start wg-quick@wg0'
```

**[server]** The safety net: in five minutes, the server puts the old config back unless you cancel it.

```bash
sudo systemd-run --unit=wg-apply sh -c 'systemctl stop wg-quick@wg0; cp -p /etc/wireguard/wg0.conf.new /etc/wireguard/wg0.conf; systemctl start wg-quick@wg0'
```

**[server]** Stops WireGuard with the **old** file (so the old PostDown removes exactly what the old PostUp added), swaps in the new file, and starts again. Your session freezes; reconnect after 10–15 seconds.

```bash
sudo iptables -L FORWARD -n -v --line-numbers && sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE
```

**[server, after reconnecting]** Lists FORWARD and counts the NAT rules. Expect five REJECT lines at the top (in `wg0`, out `*`, one per range, `reject-with icmp-admin-prohibited`), then the RELATED,ESTABLISHED ACCEPT, the `wg0 → <WAN_IF>` ACCEPT, and the final `icmp-host-prohibited` REJECT: eight rules. The count must be `1`.

```bash
sudo systemctl stop wg-revert.timer
```

**[server]** Cancels the rollback now that the new rules are live and SSH works.

```bash
sudo rm /etc/wireguard/wg0.conf.bak /etc/wireguard/wg0.conf.new
```

**[server]** Deletes the two copies. Each holds the server's private key, and forgotten copies of a key are how keys leak (5.6).

Your `wg0.conf` should now match [`server/wg0.conf.example`](../server/wg0.conf.example), apart from your keys and `<WAN_IF>`.

> If the revert *did* fire: a failed `up` leaves behind whatever PostUp lines ran before the error. Check that the MASQUERADE count is `1` and the FORWARD listing has no duplicates before you try again.

### Test it from the Mac

With `AllowedIPs = 0.0.0.0/0`, the Mac sends everything into the tunnel **except** destinations it has a more specific route for: your home LAN subnet and link-local `169.254.0.0/16` stay on Wi-Fi. So pinging `169.254.169.254`, or an address in your home subnet, proves nothing: the packet never enters the tunnel. Test with a private address your Mac has no route for.

```bash
route -n get 172.16.0.1 | grep interface
```

**[mac, tunnel on]** Must print `utunN`, the tunnel. If it prints `en0`, your home LAN uses that range: pick another test address, such as `10.255.255.1` or `100.64.0.1`.

```bash
ping -c 2 172.16.0.1
```

**[mac, tunnel on]** Expect `92 bytes from 10.8.0.1: Communication prohibited by filter`: that's how macOS shows ICMP type 3 code 13 from your server's REJECT. The `Request timeout` lines are normal, because an ICMP error doesn't count as a reply. A plain timeout with no "prohibited" line means the rule didn't match: check the order in the listing above.

```bash
sudo iptables -L FORWARD -n -v | grep 172.16
```

**[server]** The `pkts` counter on the `172.16.0.0/12` line has gone up by 2: proof that it was this rule.

### Already in place, by design

- **No client-to-client traffic:** no `-i wg0 -o wg0` ACCEPT, and now the `10.0.0.0/8` REJECT.
- **A stateful return path:** the internet can't start connections into the tunnel, only answer the Mac's.
- **A silent WireGuard port:** packets without a valid key get no response at all.

### Audit what's listening

```bash
sudo ss -tulpn
```

**[server]** Lists every listening TCP and UDP socket with its process. Expect:

- **sshd on port 22**, on `0.0.0.0` and `[::]`. Because of socket activation, both `sshd` and `systemd` (pid 1) show as owners. Listening on all addresses is fine: the firewall only lets connections in on `wg0`.
- **systemd-resolved** on `127.0.0.53` and `127.0.0.54`: local only.
- **WireGuard on UDP 51820**, with **no process name**: the socket belongs to the kernel module, not to a program.
- Whatever your provider's image adds. On the reference setup there was nothing else. [Part 8](08-adguard-home.md) later adds AdGuard Home, bound to `10.8.0.1` only.

Investigate anything else listening on `0.0.0.0`, `[::]` or `*`.

```bash
sudo iptables -S && sudo iptables -t nat -S
```

**[server]** Prints the live rules in the same syntax as `rules.v4`, for a final review.

---

## 5.6 Keys: safe storage and rotation

### How WireGuard keys work over time

WireGuard keys don't expire, and there's no certificate authority or revocation list. A peer is trusted because its public key is written in the other side's config, like SSH's `authorized_keys`. Revoking a peer means deleting its `[Peer]` block.

The static keys don't encrypt your traffic directly either. Every handshake (at least every two minutes) creates fresh ephemeral keys, and the session keys are derived from those plus the static keys and the PSK. So a static key stolen *later* can't decrypt traffic recorded *earlier*: that's **forward secrecy**. What a stolen static key gives is **impersonation from then on**. The Mac's key lets someone join your VPN as your Mac. The server's key lets someone pose as your server, if they can also get onto the network path between you.

So rotation is driven by events, plus an optional routine rotation that limits how long an undetected leak stays useful:

| Key | Rotate when | How | Affects |
|---|---|---|---|
| Mac key + its PSK | Mac lost, sold or compromised; config file leaked; optionally once a year | Add a new peer → switch the Mac to it → remove the old peer ([below](#rotating-the-macs-key)) | The Mac only |
| Server key | Server compromised, a backup of `/etc/wireguard` leaked, or someone saw `wg0.conf` | New key pair → apply live → update `PublicKey` on the Mac → persist in `wg0.conf` → delete old copies ([below](#rotating-the-server-key)) | Every device |
| SSH key | Mac lost or compromised | New key pair → add it to the server → test → remove the old one ([below](#rotating-the-ssh-key)) | Admin access |

The PSK sits in the same client config as the Mac's private key, so the two leak together: always rotate them as a pair.

The policy chosen for the reference setup: rotate on any of the events above, plus the Mac key and PSK once a year. The server key changes only after an incident. You'll find the yearly rotation again in the maintenance routine ([Part 6.3](06-operations.md#63-maintenance-routine)).

**If your Mac is lost**, it was your only peer *and* your only SSH key, so you can't reach the server from another device through the tunnel. The way in is your provider's rescue mode (5.2, Step 2): from there you remove the Mac's `[Peer]` block and its line in `/root/.ssh/authorized_keys`. [Part 6.4](06-operations.md#64-recovery) covers this case.

### Rotating the Mac's key

> **Not yet performed on the reference setup.** The yearly rotation is scheduled, not done. The steps use only commands from earlier parts, but read them through before you start.

The order keeps you safe: the old peer keeps working until the new one is tested. And this time the Mac's private key never leaves the Mac: the app generates it.

Two peers can't share an address (each `AllowedIPs` must be unique, [Part 1.4](01-how-vpns-work.md#14-how-wireguard-works)), so the new peer gets a new one, `10.8.0.3`. Nothing in this course depends on the Mac being `10.8.0.2`: the firewall matches `wg0` and fail2ban ignores the whole `10.8.0.0/24`.

**1. Create the new key pair on the Mac.** In the WireGuard app's **Manage Tunnels** window, click **+** under the tunnel list and choose **Add Empty Tunnel…**. The app generates a private key and shows the matching **Public key**. Name the tunnel `wg-vpn-new`, copy the public key, and leave the window open.

**2. Add the new peer on the server.**

```bash
sudo cp -p /etc/wireguard/wg0.conf /etc/wireguard/wg0.conf.bak
```

**[server]** Rollback copy of the config. It holds the server's private key: you delete it in step 5.

```bash
echo '<NEW_MAC_PUBLIC_KEY>' | sudo tee /etc/wireguard/clients/mac2.pub > /dev/null && sudo sh -c 'umask 077; wg genpsk > /etc/wireguard/clients/mac2.psk'
```

**[server]** Stores the public key you copied (replace `<NEW_MAC_PUBLIC_KEY>`, keeping the quotes) and generates a new PSK. A public key isn't secret, so it may appear on a command line.

```bash
sudo sh -c 'cat >> /etc/wireguard/wg0.conf <<EOF

### Client mac2
[Peer]
PublicKey = $(cat /etc/wireguard/clients/mac2.pub)
PresharedKey = $(cat /etc/wireguard/clients/mac2.psk)
AllowedIPs = 10.8.0.3/32
EOF'
```

**[server]** Appends the new peer, with a `### Client` comment for `wg-status.sh`.

```bash
sudo bash -c 'wg syncconf wg0 <(wg-quick strip wg0)'
```

**[server]** Applies the peer change to the running interface without touching existing sessions ([2.7](02-server-setup.md#changing-things-later)).

**3. Complete the new tunnel on the Mac.** Fill in the rest of `wg-vpn-new`'s config. Keep the `PrivateKey` line the app generated, and copy everything else from your current tunnel (select `wg-vpn` → **Edit** to see it), changing only `Address` and `PresharedKey`:

```ini
[Interface]
PrivateKey = (generated by the app: leave it)
Address = 10.8.0.3/32
DNS = (same as in wg-vpn)

[Peer]
PublicKey = <SERVER_PUBLIC_KEY>
PresharedKey = (paste the new PSK)
Endpoint = <SERVER_PUBLIC_IP>:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

```bash
ssh vpn 'sudo cat /etc/wireguard/clients/mac2.psk' | pbcopy
```

**[mac]** Copies the new PSK to the clipboard, ready to paste, without showing it on screen.

Paste it, click **Save**, then clear the clipboard:

```bash
pbcopy < /dev/null
```

**[mac]** Empties the clipboard, so the PSK doesn't linger there.

Select `wg-vpn-new` and click **Activate**. The app runs one tunnel at a time, so `wg-vpn` deactivates.

```bash
curl -4 -s https://ifconfig.me; echo; ssh vpn 'sudo wg-status.sh'
```

**[mac]** Must print `<SERVER_PUBLIC_IP>`, then a status table where `mac2` (`10.8.0.3`) has a fresh handshake. If anything fails, activate `wg-vpn` again: the old peer still works, and nothing is lost.

**4. Remove the old peer.**

```bash
sudo nano /etc/wireguard/wg0.conf
```

**[server]** Delete the old block: the `### Client mac` line through `AllowedIPs = 10.8.0.2/32`. Leave `[Interface]` and the `mac2` block alone.

```bash
sudo bash -c 'wg syncconf wg0 <(wg-quick strip wg0)' && sudo wg-status.sh
```

**[server]** Applies the removal. The status table now lists only `mac2`. From this moment, the old key and PSK open nothing.

**5. Clean up.**

```bash
sudo rm /etc/wireguard/wg0.conf.bak /etc/wireguard/clients/mac.pub /etc/wireguard/clients/mac.psk
```

**[server]** Deletes the rollback copy (it holds the server's private key and the old PSK) and the old peer's files.

In the app, select the old `wg-vpn` tunnel and choose **Delete Selected**. Then select `wg-vpn-new` → **Edit**, change its name to `wg-vpn`, and **Save**, so the `scutil --nc ... wg-vpn` commands in this course keep working. Finally, take a fresh backup ([Part 6.1](06-operations.md#61-encrypted-backups)) and delete the older ones: they still hold the old PSK.

### Rotating the server key

> **Not performed live on the reference setup.** The persist step (`awk` below) was tested on copies of the files on the server; the live swap wasn't run. It's here because a leaked server backup is exactly when you'd need it, and that's a bad moment to work it out.

The risky part: the moment the server switches keys, the Mac can't complete a handshake until it has the new public key, and your SSH session runs through that tunnel. So collect the new public key first, arm a revert timer, and remember that changing `PublicKey` in the app needs no SSH. Run these in a root shell (`sudo -i`):

```bash
umask 077; cd /etc/wireguard && wg genkey > server.key.new && wg pubkey < server.key.new > server.pub.new && cat server.pub.new
```

**[server, root]** Creates the new key pair next to the old one and prints the new **public** key. Copy it now, before anything changes.

```bash
systemd-run --unit=wgkey-revert --on-active=10min /usr/bin/wg set wg0 private-key /etc/wireguard/server.key
```

**[server, root]** In ten minutes, puts the old key back on the running interface unless you cancel it, so a mistake can't lock you out for long.

```bash
wg set wg0 private-key /etc/wireguard/server.key.new
```

**[server, root]** Swaps the key on the running interface. Peers, routes and firewall rules stay as they are (no PostUp or PostDown runs), but current sessions end, so your SSH session freezes here.

On the Mac: select `wg-vpn` → **Edit** → set `PublicKey` in `[Peer]` to the new public key → **Save**, then deactivate and activate the tunnel. Reconnect with `ssh vpn` and open a root shell again (`sudo -i`):

```bash
umask 077; cd /etc/wireguard
```

**[server, root]** The new shell lost both. Without `umask 077`, the file written below would be readable by everyone (`644`).

```bash
wg show wg0 | grep -E 'public key|latest handshake' && systemctl stop wgkey-revert.timer
```

**[server, root]** Shows the new public key and a fresh handshake, and only then cancels the revert.

`wg set` changed only the running interface. The next `wg-quick up`, including the one after any automatic reboot (5.4), reads `wg0.conf` again and would bring back the old key, locking out the updated Mac. Persist it:

```bash
awk 'NR==FNR {k=$0; next} /^PrivateKey *=/ {$0="PrivateKey = " k} 1' server.key.new wg0.conf > wg0.conf.new
```

**[server, root]** Writes a copy of `wg0.conf` with the new private key. `awk` reads the key from the file, so it never appears on a command line (visible to other users in `ps`) or in your terminal.

```bash
[ "$(grep '^PrivateKey' wg0.conf.new | cut -d' ' -f3 | wg pubkey)" = "$(wg show wg0 public-key)" ] && mv wg0.conf.new wg0.conf && mv server.key.new server.key && mv server.pub.new server.pub && echo persisted
```

**[server, root]** Only if the key in the new file matches the running interface, moves the files into place (overwriting the old key) and prints `persisted`. Then `exit` the root shell.

A rotation isn't finished while old copies of the key exist. Delete any `wg0.conf.bak` you made, take a fresh backup ([Part 6.1](06-operations.md#61-encrypted-backups)), then delete the older backups: they still hold the old key.

### Rotating the SSH key

> **Not performed on the reference setup.**

1. On the Mac, create a new key: `ssh-keygen -t ed25519 -f ~/.ssh/vpn_ed25519_new -C "wireguard-vpn"`.
2. Append the new **public** key to the server: `ssh vpn 'cat >> ~/.ssh/authorized_keys' < ~/.ssh/vpn_ed25519_new.pub`.
3. Test it in a new window: `ssh -i ~/.ssh/vpn_ed25519_new -o IdentitiesOnly=yes vpn 'echo new key OK'`.
4. Change `IdentityFile` in the `vpn` block of `~/.ssh/config` to the new file, test `ssh vpn` again, then delete the old key's line from `/root/.ssh/authorized_keys` on the server and the old key files on the Mac.

### Storing configs safely

A client config is a **credential**: with it, anyone can use your VPN as you, and whatever they do traces back to your server's IP, which is rented in your name.

- **The live copy** is in the WireGuard app, which stores configs in the macOS Keychain. You rarely need another.
- **Don't keep configs** in Downloads, email, chat apps, Notes, cloud drives in plain form, or Git. (This repository's `.gitignore` excludes `*.conf`, `*.key` and `*.psk` for that reason.)
- **If you want a backup** of the Mac's config, keep it encrypted: as a file attached to an entry in your password manager. The server's config is backed up `age`-encrypted in [Part 6.1](06-operations.md#61-encrypted-backups).
- **Keep FileVault on.** It protects the disk of a Mac that's switched off. On an unlocked Mac, every file is readable, so a lock screen and a short auto-lock time matter too.

**A passphrase on the SSH key?** The tunnel config and the SSH key live on the same Mac. Without a passphrase, whoever copies `~/.ssh` (malware, a stolen unlocked laptop) gets root on your server, but they'd also need to be inside your tunnel, which needs the WireGuard key from the Keychain. With a passphrase, a copied key file is useless on its own; the cost is typing it, or letting macOS keep it in the Keychain (`AddKeysToAgent yes` and `UseKeychain yes`, [2.4](02-server-setup.md#two-ssh-aliases)). The reference setup chose no passphrase and relies on FileVault and the login password. If you decide otherwise later:

```bash
ssh-keygen -p -f ~/.ssh/vpn_ed25519
```

**[mac]** Adds or changes the key's passphrase. Only the file's encryption changes; the key itself stays the same, so nothing changes on the server.

### Check the server side

```bash
sudo ls -la /etc/wireguard /etc/wireguard/clients
```

**[server]** Both directories should show `drwx------` and every file `-rw-------`, owner `root`. You should see only `server.key`, `server.pub`, `wg0.conf`, and in `clients/` your Mac's `.pub` and `.psk`. Files like `*.bak`, `*.new` or `clients/*.conf` and `clients/*.key` are leftovers holding keys: delete them.

```bash
sudo wc -l /root/.ssh/authorized_keys
```

**[server]** Counts the SSH keys that can log in as root. On a fresh setup it's `1`: your Mac's key. Any key you don't recognize is a door you didn't build.

---

## 5.7 Your provider account

Whoever controls the provider portal controls the server, whatever its SSH settings say: they can reset access, boot rescue mode and read the disk, or delete everything. So:

- Use a **unique, strong password**, stored in your password manager.
- Turn on **two-factor authentication** if the provider offers it, and store the recovery codes in your password manager too.
- Use an **email address you actually read** for the account: billing problems and abuse reports arrive there, and an unpaid invoice can take your server offline.

---

## Checkpoint

You now have:

- SSH that accepts **keys only** (`10-hardening.conf`, read before any provider drop-in), reachable **only through the tunnel**, on IPv4 and IPv6, with a recovery path you've located.
- fail2ban running with nftables bans, never banning your own tunnel addresses.
- Daily security updates, with automatic reboots at a quiet hour, on a server clock set to UTC.
- A FORWARD chain that refuses private, CGNAT and link-local destinations from the tunnel, tested from the Mac.
- A key policy: what to rotate when, how, and where configs may and may not live. No key leftovers on the server.

Prove it from your Mac:

```bash
ssh vpn 'sudo sshd -T | grep -E "^(passwordauthentication|permitrootlogin|maxauthtries) "; sudo iptables -S INPUT | grep -c -- "-i wg0 .*--dport 22"; sudo ip6tables -S INPUT | grep -c -- "-i wg0 .*--dport 22"; sudo fail2ban-client get sshd ignoreip; apt-config dump | grep -c "Automatic-Reboot \"true\""; sudo iptables -S FORWARD | grep -c icmp-admin-prohibited; sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE'
```

**[mac]** Should print `maxauthtries 3`, `permitrootlogin without-password` and `passwordauthentication no`; then `1` and `1` (the SSH rule is tunnel-only in IPv4 and IPv6); the fail2ban ignore list including `10.8.0.0/24`; `1` (automatic reboots on); `5` (one REJECT per private range); and `1` (one MASQUERADE).

And with the tunnel **off** (`scutil --nc stop wg-vpn`), `nc -vz -G 5 <SERVER_PUBLIC_IP> 22` must say `Connection refused`. Turn the tunnel back on with `scutil --nc start wg-vpn`.

[Part 6](06-operations.md) backs up this hardened server, monitors it and gives you a maintenance routine. Do it soon: a hardened server without a backup is one disk failure away from Part 2.

### Self-test (answers in [answers.md](answers.md#part-5))

1. Your provider's image ships `50-cloud-init.conf` with `PasswordAuthentication yes`. You add `99-hardening.conf` with `PasswordAuthentication no`, restart SSH, and passwords are still accepted. Why, how would you have spotted it, and what's the fix?
2. After 5.2, an edit to `wg0.conf` breaks WireGuard, and you didn't arm a revert timer. How do you get back in, and what do you change once you're there?
3. Why must the new REJECT line come *after* the existing PostUp lines, and why do you stop WireGuard *before* swapping in the edited `wg0.conf`?
4. Your Mac was stolen. Which keys must change: the Mac's, the server's, or both? What if instead a backup of `/etc/wireguard` leaked?
5. unattended-upgrades installed a new kernel, but `uname -r` still shows the old one. Why, and what decides when that changes?

[← Part 4](04-verify.md) · [Course home](../README.md) · [Next: Part 6, operations →](06-operations.md)
