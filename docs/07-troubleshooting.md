# Part 7: Troubleshooting

[← Part 6](06-operations.md) · [Course home](../README.md) · [Next: Part 8, AdGuard Home →](08-adguard-home.md)

**What you'll do:** learn to place any "the VPN doesn't work" on one layer within a few commands. You'll get a symptom table, the diagnostic tools, and the two traps that make captures misleading. Then you'll break your own VPN twice on purpose, each time with an automatic undo, so you know what those failures look like before you meet them for real. The last two sections cover MTU problems and networks that block WireGuard's port.

**Time:** mostly reference. The two simulations in 7.4 take about 30 minutes.

**You need:** the server from [Part 6](06-operations.md), with `ssh vpn` working while the tunnel is on, and your backup up to date. For the simulations: two or three Terminal windows. During them, your Mac can't open new connections for about 2 minutes (simulation 1), and its tunnel is cut for about 45 seconds (simulation 2). Neither one stops `wg-quick@wg0`, so your Healthchecks alert (6.2) doesn't fire.

## Contents

- [7.1 The method: work up the layers](#71-the-method-work-up-the-layers)
- [7.2 Symptom, cause, fix](#72-symptom-cause-fix)
- [7.3 Diagnostic toolkit](#73-diagnostic-toolkit)
- [7.4 Reading a failing capture](#74-reading-a-failing-capture)
- [7.5 MTU problems in depth](#75-mtu-problems-in-depth)
- [7.6 Networks that block WireGuard's port](#76-networks-that-block-wireguards-port)
- [Checkpoint](#checkpoint)

---

## 7.1 The method: work up the layers

Don't guess. Find the lowest layer that fails: everything above it fails too, so that's where the problem is.

```
6. DNS        names resolve?                    dig example.com  vs  dig @1.1.1.1 example.com   [mac]
5. Beyond     internet through the server?      ping -c 3 1.1.1.1                                [mac]
4. Tunnel     server's tunnel address answers?  ping -c 3 10.8.0.1                               [mac]
3. Handshake  keys accepted?                    sudo wg show wg0 latest-handshakes               [server]
2. Arrival    packets reach the server?         sudo tcpdump -ni <WAN_IF> udp port 51820         [server]
1. Service    wg0 up and listening?             systemctl status wg-quick@wg0                    [server]
```

Start at the top with the symptom you have, and walk down until a check passes. The layer just above the first passing check is broken. If `ping 10.8.0.1` works but `ping 1.1.1.1` doesn't, layers 1–4 are fine and the problem is forwarding or NAT on the server.

**The catch since Part 5.2:** the server-side checks (layers 1–3) need SSH, and SSH only works through the tunnel. If the tunnel itself is down, you can't look at the server directly. In that case:

1. **Try another network.** Turn on your phone's hotspot, join it with the Mac and reconnect the tunnel. If it works there, the server is fine and the first network is blocking or mangling the traffic: see the rows for networks in 7.2, then [7.5](#75-mtu-problems-in-depth) and [7.6](#76-networks-that-block-wireguards-port). Once you're connected, you can also run the server-side checks.
2. **Was it a change you just made?** Wait for the revert timer you armed ([5.2](05-hardening.md#step-3-change-the-firewall-safely)) to run.
3. **Reboot the server from your provider's portal.** Most portals have a reboot or power-cycle button. The server comes back from the files on disk, so anything that was broken only in the running state (a rule added by hand, a stopped service) is gone. The monthly test reboot (6.3) is what makes this safe: it proves the files on disk are good.
4. **Fix the files in rescue mode** ([6.4](06-operations.md#rescue-mode)) if the files themselves are broken.

---

## 7.2 Symptom, cause, fix

**"No handshake"** means: on the server, `sudo wg show wg0` shows no `latest handshake` for the peer, or one older than about 3 minutes while the tunnel is on (with traffic flowing, WireGuard makes a new handshake every 2 minutes). In the app, **Data received** stops growing while **Data sent** keeps going up.

| Symptom | Likely cause | How to confirm | Fix |
|---|---|---|---|
| **No handshake**, and the server's `tcpdump` shows **nothing** arriving | A cloud firewall in front of the server without UDP 51820 (if your provider has one, [2.5](02-server-setup.md#25-is-there-a-cloud-firewall)); a wrong `Endpoint` IP or port on the Mac; the local network blocks UDP | `sudo tcpdump -ni <WAN_IF> udp port 51820` while the Mac connects; try the Mac on a phone hotspot | Allow **UDP** 51820 in the cloud firewall; correct `Endpoint` (app → **Edit**); for one blocking network, [7.6](#76-networks-that-block-wireguards-port) |
| **No handshake**; 148-byte packets **arrive**, the server never answers | The OS firewall drops them (`tcpdump` sees packets *before* iptables, so "arrives" doesn't mean "accepted"); the Mac has the wrong server `PublicKey`; the server doesn't know the Mac's public key (a typo, or a new key in the app) | `sudo iptables -L INPUT -v -n --line-numbers`: does a DROP or REJECT counter rise? Compare the **Public key** in the app with `sudo wg show wg0 peers`; the debug log (7.3) | Fix the rule order ([2.6](02-server-setup.md#26-the-os-firewall)); correct the key, then `wg syncconf` ([2.7](02-server-setup.md#changing-things-later)) |
| **No handshake**; 148 in, **92 out**, repeating every 5 seconds | The `PresharedKey` differs between the Mac and the server | The capture pattern ([7.4](#74-reading-a-failing-capture)); compare the PSK in the app with `/etc/wireguard/clients/mac.psk` (on screen only) | Make them identical |
| The server **sends** 148-byte packets and the Mac's 92-byte answers arrive, but the handshake never completes | Incoming UDP is dropped on the server *after* `tcpdump` saw it: the server stopped hearing the Mac, so it started the handshakes itself | Simulation 2 in [7.4](#simulation-2-wireguards-port-dropped) shows exactly this; `iptables -L INPUT -v -n` | Remove the DROP |
| **No handshake after a reboot** | `wg-quick@wg0` not enabled, a syntax error in `wg0.conf`, or the rules files not loaded | `systemctl is-enabled wg-quick@wg0 netfilter-persistent`; `journalctl -u wg-quick@wg0 -b --no-pager` | Enable the service; fix the line the journal names; you get in with rescue mode ([6.4](06-operations.md#rescue-mode)) |
| **Handshake OK**, but `ping 10.8.0.1` fails | The Mac's `Address` doesn't match the server's `AllowedIPs` for the peer, so the server drops every data packet ([3.1](03-mac-client.md#31-the-client-config-line-by-line)) | `sudo wg show wg0 allowed-ips` vs the app's `Address` line; the debug log says *unallowed src IP* | Make both `10.8.0.2/32` |
| **Handshake OK**, `ping 10.8.0.1` OK, **no internet** | IP forwarding off; the FORWARD ACCEPT missing or below a REJECT; the MASQUERADE rule missing or naming the wrong interface | `sysctl net.ipv4.ip_forward`; `sudo iptables -L FORWARD -v -n --line-numbers`; `sudo iptables -t nat -L POSTROUTING -v -n`; `sudo tcpdump -ni <WAN_IF> icmp` shows `10.8.0.2 >` leaving = no NAT (simulation 1 in 7.4) | Fix the sysctl ([2.7, Step 4](02-server-setup.md#step-4-enable-ip-forwarding)) or `<WAN_IF>` in `wg0.conf`, applied with stop → swap → start ([5.5](05-hardening.md#apply-it-safely)). Flows that started during the outage stay broken until you restart them ([7.4](#simulation-1-nat-missing)) |
| One **private address** (`10.x`, `172.16–31.x`, `192.168.x`, `100.64.x`, `169.254.x`) fails through the tunnel with `Communication prohibited by filter` | By design: the FORWARD rule from [5.5](05-hardening.md#55-least-privilege-forwarding) refuses private destinations | `sudo iptables -L FORWARD -v -n`: the counter on the matching range rises | Nothing to fix. Your home LAN isn't affected: it has its own route on the Mac |
| **IPs work** (`ping 1.1.1.1`), **names don't** | No `DNS =` line, or a resolver the Mac can't reach (after [Part 8](08-adguard-home.md): AdGuard Home down, or port 53 not allowed on `wg0`); a captive portal | `dig @1.1.1.1 example.com` works, `dig example.com` doesn't; `scutil --dns` | Correct `DNS =`; for AdGuard Home, see [8.11](08-adguard-home.md#symptoms-and-fixes) |
| Works at home, **not on a phone hotspot** (mobile data) | The mobile operator blocks or slows UDP; a smaller MTU on the mobile path; short CGNAT timeouts | Does the server's `tcpdump` see packets from the hotspot's address? Handshake OK but pages stall = MTU | Test with `MTU = 1280` on the Mac ([7.5](#75-mtu-problems-in-depth)); keep `PersistentKeepalive = 25`; another port ([7.6](#76-networks-that-block-wireguards-port)) |
| Works on the hotspot, **not on one Wi-Fi** (office, hotel, campus) | The network allows only common ports; a captive portal you haven't completed | Does the portal page load with the tunnel off? | Deactivate the tunnel, log in to the portal, activate again; UDP 443 ([7.6](#76-networks-that-block-wireguards-port)) |
| **Slow** | Your ISP's international capacity or routing to the server's region; an MTU problem; a busy single-core VPS; the Wi-Fi itself; local sites now travel via the server's region | iperf3 through the tunnel vs a speed test without it ([4.8](04-verify.md#48-speed-and-latency)); `top` on the server during a test | MTU ([7.5](#75-mtu-problems-in-depth)); a bigger plan if `top` shows the CPU maxed out; turn the tunnel off for local services |
| **Handshake OK, ping OK, small pages load, big downloads stall**; SSH hangs on long output | MTU: packets too big for some link, and the ICMP "fragmentation needed" messages lost | `ping -D -s 1392 -c 3 10.8.0.1` fails while `-s 1200` works ([4.7](04-verify.md#47-mtu-through-the-tunnel)) | [7.5](#75-mtu-problems-in-depth) |
| Works, then **stops after the Mac was idle** | No keepalive, so a NAT on the way forgot the UDP mapping | The server's handshake is old although the app says active | `PersistentKeepalive = 25` on the Mac |
| Handshakes **suddenly rejected after the Mac's clock jumped back** | Replay protection: WireGuard rejects a handshake whose timestamp is older than the last one it saw from that key | The debug log mentions an invalid or replayed handshake initiation | Fix the Mac's clock (let it set the date and time automatically). The server keeps the last timestamp only in memory, so a server reboot also clears it |
| **Healthchecks DOWN email**, but the VPN works | A service in `EXTRA_UNITS` is down (Part 8 adds AdGuard Home); the check's `curl` failed | `journalctl -u wg-healthcheck -n 20 -o cat`; `systemctl list-timers 'wg-*'` | Start the failed unit; fix what the log names ([6.2](06-operations.md#62-monitoring)) |
| **Locked out of SSH** | SSH only works through the tunnel ([5.2](05-hardening.md#52-ssh-only-through-the-tunnel)), and the tunnel is down: a broken `wg0.conf` or firewall change, a failed boot, or a lost Mac | With the tunnel **off**, `ping <SERVER_PUBLIC_IP>`: an answer means the server runs and only WireGuard or SSH is broken (INPUT accepts ICMP). The portal shows whether it's powered on | The steps at the end of [7.1](#71-the-method-work-up-the-layers): revert timer, portal reboot, then rescue mode ([6.4](06-operations.md#rescue-mode)). A lost Mac: [6.4](06-operations.md#if-your-mac-is-lost-or-stolen) |
| **Duplicate FORWARD or NAT rules**, or rules left behind after `down` | `netfilter-persistent save` copied PostUp rules into `rules.v4`; or `wg0.conf` was edited, then restarted ([2.7](02-server-setup.md#changing-things-later)) | `sudo grep -c MASQUERADE /etc/iptables/rules.v4` > 0; `sudo iptables -t nat -S POSTROUTING \| grep -c MASQUERADE` > 1 | Put back a `rules.v4` without PostUp rules (from your backup, 6.1), then apply it with the stop → restore → start job ([5.2, Step 3](05-hardening.md#step-3-change-the-firewall-safely)), or reboot |
| Everything works, but **some sites block you**, show CAPTCHAs, or refuse to stream | The server's IP belongs to a datacenter range, which sites flag as "hosting" | The same site works with the tunnel off | Nothing to fix on the server; turn the tunnel off for those sites ([1.6](01-how-vpns-work.md#16-what-a-self-hosted-vpn-does-and-doesnt-protect-you-from)) |
| The Mac shows the tunnel **active, but no traffic** | Another VPN, a corporate client, or a network filter (Little Snitch, LuLu, some antivirus) competing for the routes | Disconnect other VPNs; `route -n get 1.1.1.1` shows which interface wins | Run one full-tunnel VPN at a time; allow WireGuard in the filter |

---

## 7.3 Diagnostic toolkit

### On the server

```bash
sudo wg show
```

**[server]** Shows the interface, the peer, its endpoint, the latest handshake and the transfer counters. Always the first command. `sudo wg-status.sh` (3.4) shows the same with the peer's name.

```bash
systemctl status wg-quick@wg0 --no-pager; journalctl -u wg-quick@wg0 -b --no-pager | tail -30
```

**[server]** Shows whether the service started, and its log lines from this boot: config errors and failing PostUp commands show up here.

```bash
sudo tcpdump -ni <WAN_IF> udp port 51820
```

**[server]** Shows every WireGuard packet arriving and leaving on the internet-facing interface, with its UDP payload size. The size tells you the message type (table below). Stop it with Ctrl-C.

| UDP payload | WireGuard message |
|---|---|
| 148 bytes | Handshake initiation |
| 92 bytes | Handshake response |
| 32 bytes | Keepalive (an empty data packet) |
| Anything else | Data: the encrypted inner packet, padded to a multiple of 16 bytes, plus 32. With `MTU = 1420` the largest is 1452 |

> ⚠️ **`tcpdump` sees a packet before iptables does.** It copies packets at the network driver. A packet you see arriving may still be dropped by INPUT a moment later. Always check the firewall counters too.

```bash
sudo tcpdump -ni wg0
```

**[server]** Shows the decrypted traffic inside the tunnel: do the Mac's packets come out of WireGuard at all?

```bash
sudo iptables -L -v -n --line-numbers; sudo iptables -t nat -L -v -n
```

**[server]** Lists every rule with **packet counters**. Run it twice while you test: the counter that rises shows which rule matches.

```bash
sudo apt install conntrack
```

**[server]** Installs the `conntrack` tool, which shows the kernel's connection-tracking table. Ubuntu's server image doesn't include it.

```bash
sudo conntrack -L -s 10.8.0.2
```

**[server]** Lists the flows the Mac has open through the server. Each line has two halves: the packet as it was sent, and the reply conntrack expects. If NAT applied, the reply goes to the server's public IP; if not, to `10.8.0.2`. Simulation 1 in 7.4 shows why that matters.

### WireGuard's kernel debug log

WireGuard is silent by default. Ubuntu's kernel supports *dynamic debug*, which makes it explain what it does:

```bash
echo 'module wireguard +p' | sudo tee /sys/kernel/debug/dynamic_debug/control
```

**[server]** Turns on WireGuard's debug messages in the kernel log.

```bash
sudo dmesg -wT | grep -i wireguard
```

**[server]** Follows the kernel log live. Look for *Receiving handshake initiation from peer…*, *Invalid handshake initiation from…* (a key problem) and *Packet has unallowed src IP…* (an `AllowedIPs` mismatch). Stop it with Ctrl-C.

```bash
echo 'module wireguard -p' | sudo tee /sys/kernel/debug/dynamic_debug/control
```

**[server]** Turns the debug messages off again: they're noisy.

### On the Mac

```bash
scutil --nc status wg-vpn | head -1
```

**[mac]** Shows whether the `wg-vpn` tunnel is `Connected`, the same as the app's status.

```bash
route -n get 1.1.1.1 | grep interface; route -n get <SERVER_PUBLIC_IP> | grep interface
```

**[mac]** Shows which interface each destination uses. With the tunnel on, both show `utunN`, **including the server's own public IP**. That's expected: the app's encrypted packets still leave through Wi-Fi ([4.3](04-verify.md#43-routing-and-dns-on-the-mac)). It also means that "testing the server from outside" only works with the tunnel off.

```bash
scutil --dns | grep 'nameserver\[' | sort -u
```

**[mac]** Shows the DNS resolvers macOS is using right now.

```bash
dig example.com; dig @1.1.1.1 example.com
```

**[mac]** Compares the system resolver with a direct query to a public one. If only the second works, the problem is your DNS setting or your resolver, not the network.

The WireGuard app's own log (**View Log** in the menu bar icon's menu) shows the handshake attempts from the Mac's side.

---

## 7.4 Reading a failing capture

Two things make captures misleading:

- **`tcpdump` runs before the firewall.** Packets can "arrive" and still be dropped.
- **NAT is decided once per flow.** The kernel decides on a flow's first packet and stores the decision in the conntrack entry. Later packets follow the entry, not the current rules. So a fixed rule doesn't fix flows that started while it was broken, and a deleted rule doesn't break flows that were already running.

You learn these fastest by producing them. Below, you first record what a healthy tunnel looks like, then break it twice. Each break is undone by a job on the server, and a revert timer undoes it again if that job fails. The steps are the ones run on the reference setup, with longer pauses so you have time to type.

The example outputs use `203.0.113.10` for the server's public IP and `198.51.100.20` for the Mac's public address. Those are documentation ranges, as in Part 1.

### A healthy baseline

```bash
ping -c 3 10.8.0.1
```

**[mac, tunnel on]** Run this, and while it runs, the next command on the server.

```bash
sudo tcpdump -ni <WAN_IF> -c 12 udp port 51820
```

**[server]** Captures 12 WireGuard packets, then stops.

A healthy capture has packets in both directions from the same address and port, and the payload sizes of data packets. On the reference setup:

```
12:00:24.568016 IP 198.51.100.20.59923 > 203.0.113.10.51820: UDP, length 112
12:00:24.569000 IP 203.0.113.10.51820 > 198.51.100.20.59923: UDP, length 1452
12:00:24.569010 IP 203.0.113.10.51820 > 198.51.100.20.59923: UDP, length 1452
12:00:24.569079 IP 198.51.100.20.59923 > 203.0.113.10.51820: UDP, length 112
...
```

`1452` is a full-size data packet: a 1420-byte inner packet plus 32 bytes. No packet is ever bigger, which confirms the server's `MTU = 1420`.

### Simulation 1: NAT missing

**What you'll see:** the MASQUERADE rule disappears for 2 minutes. The handshake and `ping 10.8.0.1` keep working, and so does your SSH session: it ends at the server, so it isn't NATed. New connections to the internet fail. A ping that was already running keeps working.

Look at the rule first:

```bash
sudo iptables -t nat -S POSTROUTING
```

**[server]** Must show exactly one line, `-A POSTROUTING -s 10.8.0.0/24 -o <WAN_IF> -j MASQUERADE`, with your interface name. The commands below delete and restore exactly this rule: if yours looks different, change them to match.

```bash
ping 1.1.1.1
```

**[mac, window 1]** The "old" flow: start it now and leave it running through the whole simulation.

```bash
sudo systemd-run --unit=sim-nat-revert --on-active=5min sh -c 'iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o <WAN_IF> -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o <WAN_IF> -j MASQUERADE'
```

**[server]** The safety net: in 5 minutes, the server adds the rule back if it's missing. `-C` checks whether the rule exists, so it never creates a duplicate.

```bash
sudo systemd-run --unit=sim-nat sh -c 'iptables -t nat -D POSTROUTING -s 10.8.0.0/24 -o <WAN_IF> -j MASQUERADE; sleep 120; iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o <WAN_IF> -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o <WAN_IF> -j MASQUERADE'
```

**[server]** The break: deletes the rule, waits 2 minutes, then adds it back. The next three steps must happen within those 2 minutes.

```bash
ping 1.1.1.1
```

**[mac, window 2]** The "new" flow, started during the outage: it gets no replies. Leave it running too. Window 1 keeps getting replies.

```bash
sudo tcpdump -ni <WAN_IF> -c 4 icmp
```

**[server]** Shows the echo requests leaving towards `1.1.1.1`. Expect two kinds of lines:

```
IP 203.0.113.10 > 1.1.1.1: ICMP echo request, id 16262, seq 41, length 64
IP 1.1.1.1 > 203.0.113.10: ICMP echo reply, id 16262, seq 41, length 64
IP 10.8.0.2 > 1.1.1.1: ICMP echo request, id 31667, seq 7, length 64
IP 10.8.0.2 > 1.1.1.1: ICMP echo request, id 31667, seq 8, length 64
```

The old ping (one ICMP `id`) still leaves with the server's public IP and gets replies. The new one (another `id`) leaves with source `10.8.0.2`, a private address. The internet can't route a reply to it, so none comes back. **A source `10.8.0.x` on the WAN interface always means NAT is missing.**

```bash
sudo conntrack -L -p icmp -s 10.8.0.2 -d 1.1.1.1
```

**[server]** Shows the two flows' conntrack entries:

```
icmp 1 25 src=10.8.0.2 dst=1.1.1.1 type=8 code=0 id=31667 [UNREPLIED] src=1.1.1.1 dst=10.8.0.2 type=0 code=0 id=31667 mark=0 use=1
icmp 1 29 src=10.8.0.2 dst=1.1.1.1 type=8 code=0 id=16262 src=1.1.1.1 dst=203.0.113.10 type=0 code=0 id=16262 mark=0 use=1
```

Read the **second half** of each line, the reply conntrack expects. The old flow expects its reply at `203.0.113.10`: NAT was decided when that flow started, while the rule existed, and the entry keeps applying it without the rule. The new flow expects its reply at `10.8.0.2`, so it was never translated, and it's `[UNREPLIED]`. The number before `src=` is the seconds left before the entry expires. Each new packet resets it to 30.

Now wait until the 2 minutes are over, then:

```bash
sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE
```

**[server]** Must print `1`: the job put the rule back.

Look at window 2: **the new ping still gets no replies**, however long you wait. Run the `conntrack` command again: the `[UNREPLIED] ... dst=10.8.0.2` entry is still there, its timer back near 30. The ping sends a packet every second, each packet resets the 30-second timeout, so the entry never expires, and the NAT rule is never consulted again for this flow.

Stop the ping in window 2 with Ctrl-C and start it again: it works at once. A new `ping` uses a new ICMP id, so it's a new flow, and new flows are NATed. Stop window 1 too.

```bash
sudo systemctl stop sim-nat-revert.timer
```

**[server]** Cancels the safety net: the job already restored the rule.

> **Why it matters outside a simulation.** After any NAT outage, apps that keep sending from the same source port (games, video calls, some VPN clients) stay broken until they go quiet for 30 seconds or restart. You can also delete their entries: `sudo conntrack -D -s 10.8.0.2 -q 10.8.0.2 -p udp` deletes every UDP flow of the Mac that was never NATed (`-q` matches the reply's destination). Repeat with `-p icmp`.

### Simulation 2: WireGuard's port dropped

**What you'll see:** for 45 seconds, the server drops every packet arriving on UDP 51820. This is what a firewall that silently drops (a cloud firewall, a hostile network, a bad rule) looks like from inside. The tunnel stops, so your SSH session freezes too: everything has to happen in a job on the server, which records what happened for you to read afterwards.

Write the job's script on the server:

```bash
sudo tee /root/sim-drop.sh >/dev/null <<'EOF'
#!/bin/sh
# Part 7.4, simulation 2: drop WireGuard's port for 45 s, record it, undo it.
DBG=/sys/kernel/debug/dynamic_debug/control
echo 'module wireguard +p' > $DBG
timeout 60 tcpdump -ni <WAN_IF> -w /root/sim-drop.pcap udp port 51820 2>/dev/null &
sleep 1
echo "BREAK $(date -u +%T)"
iptables -I INPUT 1 -p udp --dport 51820 -j DROP
sleep 45
echo "DROP rule before removal:"; iptables -L INPUT 1 -v -n
while iptables -D INPUT -p udp --dport 51820 -j DROP 2>/dev/null; do :; done
echo "RESTORED $(date -u +%T)"
sleep 14
echo 'module wireguard -p' > $DBG
wait
echo "DONE"
EOF
```

**[server]** Replace `<WAN_IF>` first. The script turns on WireGuard's debug log, captures port 51820 to a file for 60 seconds, inserts a DROP rule at the top of INPUT, removes it 45 seconds later, and turns the debug log off again. The `while` loop removes the rule even if it somehow got inserted twice.

```bash
sudo sh -n /root/sim-drop.sh && echo "syntax OK"
```

**[server]** Checks the script's syntax without running it.

```bash
sudo systemd-run --unit=sim-drop-revert --on-active=3min sh -c 'while iptables -D INPUT -p udp --dport 51820 -j DROP 2>/dev/null; do :; done'
```

**[server]** The safety net: in 3 minutes, the server removes any DROP rule on port 51820 that's still there.

```bash
ping 10.8.0.1
```

**[mac, window 1]** Start it now and leave it running: it shows when the tunnel stops and when it comes back.

```bash
sudo systemd-run --unit=sim-drop sh /root/sim-drop.sh
```

**[server]** Starts the simulation as a job. About a second later your SSH session freezes, and the ping in window 1 stops getting replies.

Now wait. After about 45 seconds, the ping gets replies again: **the tunnel recovers by itself**, without you touching the Mac. Stop the ping. Wait another 15 seconds for the job to finish, and go back to your SSH session (it usually recovers by itself; if not, reconnect with `ssh vpn`).

```bash
sudo journalctl -u sim-drop -o cat --no-pager
```

**[server]** The job's log. On the reference setup:

```
BREAK 12:00:48
DROP rule before removal:
 1097  338K DROP       17   --  *      *       0.0.0.0/0            0.0.0.0/0            udp dpt:51820
RESTORED 12:01:33
DONE
```

In 45 seconds, the DROP rule discarded 1,097 packets. Every one of them is also in the capture, because `tcpdump` saw them first.

```bash
sudo tcpdump -nr /root/sim-drop.pcap 2>/dev/null | grep -E 'length (148|92|32)$'
```

**[server]** Shows only the handshake and keepalive packets from the capture:

```
12:01:03 IP 203.0.113.10.51820 > 198.51.100.20.59923: UDP, length 148
12:01:03 IP 198.51.100.20.59923 > 203.0.113.10.51820: UDP, length 92
12:01:09 IP 203.0.113.10.51820 > 198.51.100.20.59923: UDP, length 148
12:01:09 IP 198.51.100.20.59923 > 203.0.113.10.51820: UDP, length 92
...
12:01:36 IP 203.0.113.10.51820 > 198.51.100.20.59923: UDP, length 148
12:01:36 IP 198.51.100.20.59923 > 203.0.113.10.51820: UDP, length 92
12:01:36 IP 203.0.113.10.51820 > 198.51.100.20.59923: UDP, length 32
```

(Timestamps shortened.) Two surprises:

- **The server starts the handshakes (148 out), not the Mac.** WireGuard's rule: if you sent data and have heard nothing authenticated back for 15 seconds (a 10-second keepalive timeout plus a 5-second rekey timeout), start a new handshake, and retry about every 5 seconds. The server was still sending to the Mac (replies for traffic in flight) but heard nothing, because its own firewall ate every incoming packet. So *it* became the side that retried. The Mac kept receiving the server's packets, so its own timer stayed satisfied.
- **The Mac answers every time (92 in), and it still doesn't help.** The responses arrive at the interface, `tcpdump` records them, and then the DROP rule discards them. Without the firewall counters, this capture looks like a key problem.

```bash
sudo journalctl -k --since "-5min" --no-pager | grep -i wireguard
```

**[server]** The debug log says it directly. Trimmed, from the reference setup:

```
wireguard: wg0: Retrying handshake with peer 1 (198.51.100.20:59923) because we stopped hearing back after 15 seconds
wireguard: wg0: Sending handshake initiation to peer 1 (198.51.100.20:59923)
wireguard: wg0: Handshake for peer 1 (198.51.100.20:59923) did not complete after 5 seconds, retrying (try 2)
...
wireguard: wg0: Receiving handshake response from peer 1 (198.51.100.20:59923)
wireguard: wg0: Keypair 13 created for peer 1
wireguard: wg0: Sending keepalive packet to peer 1 (198.51.100.20:59923)
```

The first handshake retry after the DROP was removed succeeded within one round trip, 3 seconds after `RESTORED`. A WireGuard tunnel heals itself: neither side has a connection that could time out and stay broken.

Clean up:

```bash
sudo systemctl stop sim-drop-revert.timer && sudo rm /root/sim-drop.sh /root/sim-drop.pcap
```

**[server]** Cancels the safety net and deletes the script and the capture (it contains your Mac's public address).

```bash
sudo iptables -S INPUT | grep -c DROP; grep wireguard /sys/kernel/debug/dynamic_debug/control | grep -c '=p'
```

**[server]** Must print `0` and `0`: no DROP rule left, and the debug log is off.

### Patterns to recognize

| What the server's `tcpdump` shows | Meaning |
|---|---|
| Nothing from the Mac | The packets never reach the server: a cloud firewall, the local network, or a wrong `Endpoint` |
| 148 in, nothing out, every 5 s | The server doesn't accept the Mac's key, the Mac has the wrong server key, or the OS firewall drops the packets (check the counters) |
| 148 in, 92 out, repeating | The server answered, but the Mac rejects the answer: a `PresharedKey` mismatch, because the PSK is only mixed in at the response |
| 148 **out**, 92 in, repeating | The server stopped hearing the Mac, although the packets arrive: something on the server drops them after `tcpdump` (simulation 2) |
| Handshakes fine, data only towards the server | The server drops the Mac's data packets (`Address` vs `AllowedIPs`), or forwarding or NAT fails: go up the layers in 7.1 |

---

## 7.5 MTU problems in depth

> **Not tested on the reference setup.** The reference path carried full-size tunnel packets, so none of these fixes was needed. The measurements are the same as in [4.7](04-verify.md#47-mtu-through-the-tunnel).

### Why it happens

Every link has a maximum packet size, its MTU. The tunnel adds 60 bytes to each packet (80 with an IPv6 outer header). If the inner packet plus that overhead is bigger than the smallest MTU on the path, the packet must be fragmented or dropped. With the "don't fragment" bit set, which TCP usually sets, a router drops it and should send back an ICMP "fragmentation needed" message, so the sender shrinks its packets. That's Path MTU Discovery. Many networks filter those ICMP messages. Then the sender never learns, and every full-size packet disappears.

The result is a very particular symptom: the handshake, pings and small requests work, but a TCP connection hangs as soon as full-size packets start flowing (after the TLS handshake, in a big download, in SSH with long output). PPPoE broadband (MTU 1492) and some mobile networks have paths smaller than 1500.

**Provider twist:** some VPS providers use jumbo frames (MTU 9000) inside their network. Without `MTU = 1420` in `wg0.conf`, `wg-quick` would give `wg0` an MTU of 8920. That's why Part 2 sets it explicitly ([2.7](02-server-setup.md#why-mtu--1420-is-set-explicitly)). Check yours with `ip link show <WAN_IF>`.

### Measure

```bash
scutil --nc stop wg-vpn
```

**[mac]** Switches the tunnel off, so the next ping measures your normal internet path.

```bash
ping -D -s 1472 -c 3 1.1.1.1
```

**[mac, tunnel off]** Sends 1500-byte packets (1472 bytes of payload plus 28 bytes of IPv4 and ICMP headers) with "don't fragment" set (`-D`). If replies come back, your path carries 1500. If you get a "frag needed" message from a router, or nothing at all, lower `-s` step by step until replies arrive: the largest working size plus 28 is your **path MTU**.

```bash
scutil --nc start wg-vpn
```

**[mac]** Switches the tunnel back on.

```bash
ping -D -s 1392 -c 3 10.8.0.1
```

**[mac, tunnel on]** Sends full-size 1420-byte packets through the tunnel. If this fails while `-s 1200` works, the path is smaller than the tunnel assumes.

The rule of thumb: **tunnel MTU = path MTU − 80**, which is safe for both IPv4 and IPv6 outer packets. Path MTU 1500 → 1420 (the default); 1492 (PPPoE) → 1412; 1460 → 1380. If you're unsure, try 1280: it's the lowest value that can still carry IPv6 inside the tunnel, and it fits any path of 1360 bytes or more.

### Fix

**On the Mac:** select `wg-vpn` → **Edit**, add this line to the `[Interface]` section, and **Save**:

```ini
MTU = 1380
```

**[mac, in the app]** Sets the Mac's tunnel MTU (use the value from the rule of thumb, or 1280 to test). The Mac then sends smaller packets, and its TCP connections announce a correspondingly smaller maximum segment size (MSS = MTU − 40). So websites send smaller segments back too. For TCP, that's often the whole fix.

**On the server**, set the same value in `wg0.conf`'s `MTU` line if the problem remains, for example with UDP-based traffic like video calls. It's an `[Interface]` line, so apply it with the safe stop → swap → start from [5.5](05-hardening.md#apply-it-safely): edit a copy, arm `wg-revert`, run the job. With a smaller `wg0` MTU, a too-big packet from the internet is caught *on the server*, and the server's own kernel sends the "fragmentation needed" message back to the sender. That message no longer depends on the network between your Mac and the server, where it was getting lost.

```bash
ip link show wg0 | head -1; sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE
```

**[server, after reconnecting]** The first line must show the new `mtu`, and the count must be `1`. Then cancel the revert timer: `sudo systemctl stop wg-revert.timer`.

Many WireGuard guides also add **TCP MSS clamping** on the server (`iptables -t mangle ... -j TCPMSS --clamp-mss-to-pmtu`). It rewrites the MSS in TCP connection requests passing through a router to fit the outgoing interface. That matters when devices *behind* a WireGuard router don't know about the tunnel. Here, the tunnel ends on the Mac itself, so the Mac's own `MTU` already sets the MSS of its connections, and the clamp adds little.

---

## 7.6 Networks that block WireGuard's port

> **Not tested on the reference setup.** No network on the way blocked UDP 51820, so this redirect was never set up there.

Some office, hotel and campus networks only allow common ports, and some mobile operators slow down unusual UDP. A cheap first step: accept WireGuard on **UDP 443** as well. That's the port HTTP/3 (QUIC) uses, so many networks leave it open.

**1. The cloud firewall**, only if your provider has one ([2.5](02-server-setup.md#25-is-there-a-cloud-firewall)): allow UDP, destination port **443**, from anywhere. Without one, there's nothing to do here.

**2. The server:** redirect UDP 443 to 51820. The two lines go into `wg0.conf`, after the last existing `PostUp` and the last existing `PostDown`:

```ini
PostUp = iptables -t nat -I PREROUTING -i <WAN_IF> -p udp --dport 443 -j REDIRECT --to-ports 51820
PostDown = iptables -t nat -D PREROUTING -i <WAN_IF> -p udp --dport 443 -j REDIRECT --to-ports 51820
```

**[server, in `wg0.conf.new`]** Rewrites the destination port of incoming UDP 443 to 51820 before the INPUT chain sees the packet, so your existing UDP 51820 rule already accepts it. Conntrack rewrites the replies back to port 443, so the Mac sees answers from the port it used. Apply it with the safe stop → swap → start from [5.5](05-hardening.md#apply-it-safely), not `restart`.

```bash
sudo iptables -t nat -S PREROUTING && sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE
```

**[server, after reconnecting]** Expect exactly one `REDIRECT --to-ports 51820` line and a MASQUERADE count of `1`. Then cancel the revert timer.

**3. The Mac:** while you're on that network, select `wg-vpn` → **Edit**, change the port in `Endpoint` to `<SERVER_PUBLIC_IP>:443`, and **Save**. Change it back to `51820` later. Both ports reach the same WireGuard, so nothing else changes. (A second tunnel with the same keys would work too, but it's one more copy of your private key to keep track of.)

This defeats simple port filters. It does **not** defeat deep packet inspection: WireGuard's fixed message sizes and format are recognizable on any port. For networks that do that, see the obfuscated protocols in [9.1](09-next-steps.md#91-obfuscated-protocols-for-networks-that-block-vpns).

---

## Checkpoint

You can now take any "the VPN doesn't work" and place it on a layer within a few commands: service, arrival, handshake, tunnel, forwarding and NAT, or DNS. You've seen two failures live and you know their signatures: a `10.8.0.x` source on the WAN interface means NAT is missing; 148 out and 92 in means the server stopped hearing the Mac. You know the traps: `tcpdump` runs before the firewall; conntrack keeps old flows on their old NAT decision; `restart` after editing PostUp/PostDown; `netfilter-persistent save`. And you know the way in when the tunnel itself is down.

Prove that both simulations left nothing behind:

```bash
ssh vpn 'sudo iptables -S INPUT | grep -c DROP; sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE; systemctl list-units --all --no-pager | grep -c "sim-"; sudo sh -c "ls /root/sim-* 2>/dev/null" | wc -l'
```

**[mac]** Should print `0` (no DROP rule), `1` (one MASQUERADE), `0` (no simulation units left) and `0` (no simulation files left).

[Part 8](08-adguard-home.md) adds a DNS resolver with ad and tracker blocking on the server. It's the first service that listens on the tunnel address, so from then on the DNS row in 7.2 points at your own server.

### Self-test (answers in [answers.md](answers.md#part-7))

1. The server's `tcpdump` shows 148-byte packets arriving from the Mac every 5 seconds and nothing going back. List the likely causes, and say how you'd tell them apart.
2. Handshake OK, `ping 10.8.0.1` OK, `ping 1.1.1.1` fails. `tcpdump -ni <WAN_IF> icmp` on the server shows echo requests leaving with source `10.8.0.2`. What's missing, and why can't a reply come back?
3. Large downloads stall while search pages load fine. Why, and what do you change first?
4. In simulation 2, the capture shows 148 bytes **out** and 92 bytes **in**, repeating. Why did the server start the handshakes, and why didn't the Mac's responses complete them? What would the reverse pattern, 148 in and 92 out, mean?
5. You put back a MASQUERADE rule that had gone missing. New pages load at once, but a `ping 1.1.1.1` you started while the rule was missing still gets no replies, however long you wait. Stop it and start it again, and it works. Why? And why did another ping, started before the rule disappeared, keep working the whole time?

[← Part 6](06-operations.md) · [Course home](../README.md) · [Next: Part 8, AdGuard Home →](08-adguard-home.md)
