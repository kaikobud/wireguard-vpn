# Part 4: Verify it works

[← Part 3](03-mac-client.md) · [Course home](../README.md) · [Next: Part 5, hardening →](05-hardening.md)

"It connects" isn't the same as "it protects me". This part proves each claim with a command or a test site, and records numbers you can compare against later, when something feels slow.

**What you'll do:** record a baseline with the tunnel off, then check with the tunnel on: your public IP, routing, DNS leaks, IPv6 leaks, the handshake on the server, the MTU through the tunnel, and speed and latency. Everything ends up in one checklist that you can re-run after any change.

**Time:** 30–45 minutes (plus 10 minutes for the optional iperf3 test).

**You need:** the working `wg-vpn` tunnel from [Part 3](03-mac-client.md), a browser, and optionally [Homebrew](https://brew.sh) for `iperf3`.

## Contents

- [4.1 Record a baseline without the VPN](#41-record-a-baseline-without-the-vpn)
- [4.2 Public IP changed](#42-public-ip-changed)
- [4.3 Routing and DNS on the Mac](#43-routing-and-dns-on-the-mac)
- [4.4 DNS leak test](#44-dns-leak-test)
- [4.5 IPv6 leak test](#45-ipv6-leak-test)
- [4.6 Handshake and traffic on the server](#46-handshake-and-traffic-on-the-server)
- [4.7 MTU through the tunnel](#47-mtu-through-the-tunnel)
- [4.8 Speed and latency](#48-speed-and-latency)
- [4.9 The checklist](#49-the-checklist)
- [Checkpoint](#checkpoint)

---

## 4.1 Record a baseline without the VPN

First, look at what the internet sees *without* the tunnel, so you know what must disappear once it's on.

```bash
scutil --nc stop wg-vpn
```

**[mac]** Deactivates the tunnel from the terminal, the same as clicking **Deactivate** in the app. (`scutil --nc list` shows the tunnel names macOS knows.)

```bash
curl -4 -s https://ipinfo.io/json
```

**[mac]** Shows your public IPv4 address, an approximate location and the network owner (`org`, your ISP) as the internet sees them.

```bash
curl -6 -s --max-time 5 https://api6.ipify.org || echo "no IPv6 on this network"
```

**[mac]** Shows your public IPv6 address, if your network has IPv6. `api6.ipify.org` has *only* an IPv6 address, so on a network without IPv6 this fails cleanly ([4.5](#45-ipv6-leak-test) explains why a dual-stack site can mislead here). If you get an address, note it: it must **not** appear once the tunnel is on.

```bash
dig +short whoami.akamai.net
```

**[mac]** Akamai's nameserver answers this name with the IP address of the **resolver** that asked it. So it shows which DNS resolver your Mac's queries really go through. Without the VPN, that's usually your ISP's resolver, or a public one your router is set to use. On the reference setup it was a Google address.

```bash
ping -c 20 1.1.1.1 | tail -1
```

**[mac]** Measures the round-trip time to Cloudflare's nearest location. The last line shows min/avg/max.

```bash
networkQuality -v
```

**[mac]** Runs Apple's built-in test of download and upload capacity and responsiveness (macOS 12 and later).

Write the numbers into the table in [4.8](#48-speed-and-latency). Then turn the tunnel back on:

```bash
scutil --nc start wg-vpn
```

**[mac]** Activates the tunnel again. Wait a few seconds for the handshake.

---

## 4.2 Public IP changed

```bash
curl -4 -s https://ipinfo.io/json
```

**[mac]** The `ip` must now be `<SERVER_PUBLIC_IP>`, `org` your hosting provider (or the name its network is registered under), and the location your server's region. Newly assigned IPs sometimes geolocate oddly for a while. The IP itself is what matters.

```bash
curl -4 -s https://ifconfig.me; echo
```

**[mac]** A second, independent service. It must print the same address.

In the browser, open <https://browserleaks.com/ip> or <https://ipleak.net>. The only public IPv4 address shown should be your server's.

---

## 4.3 Routing and DNS on the Mac

```bash
route -n get 1.1.1.1
```

**[mac]** Shows how macOS routes traffic to an ordinary internet address. The `interface:` line must be a `utunN` interface (the tunnel), not `en0` (Wi-Fi or Ethernet). The number varies: macOS gives other system services `utun` interfaces too.

```bash
ifconfig | grep -B4 'inet 10\.8\.0\.2 ' | grep -E '^utun|inet '
```

**[mac]** Finds the `utun` interface that holds your tunnel address `10.8.0.2`. It should be the same `utunN` as above, and its first line ends in `mtu 1420`.

```bash
route -n get <SERVER_PUBLIC_IP>
```

**[mac]** Shows how the Mac routes traffic to the server's **own** public IP. With the macOS WireGuard app, this **also shows `utunN`**. That's expected.

> **Why WireGuard's own packets don't loop into the tunnel.** The encrypted UDP packets are addressed to the server's public IP. If they were routed into the tunnel, each would be encrypted again and sent back into the tunnel, forever. On Linux, `wg-quick` prevents this with a firewall mark and a separate routing table. The macOS app runs WireGuard as a Network Extension, and as far as can be told, the system sends the extension's own packets out through the physical interface regardless of the routing table, so the app doesn't need an `en0` route to the server. The *effect* was verified on the reference setup (`route -n get <SERVER_PUBLIC_IP>` showed `utun`, and the VPN worked normally). The internals weren't.
>
> **What it means for you:** every *other* connection to the server's public IP, such as `ssh` or `nc`, **goes through the tunnel**. On the server it arrives on `wg0`, not on `<WAN_IF>`. So with the tunnel on, a connection to `<SERVER_PUBLIC_IP>` proves nothing about what the internet can reach. **To test what the outside world sees, switch the tunnel off first.** This matters in [Part 5.2](05-hardening.md#52-ssh-only-through-the-tunnel), when you check that public SSH is really closed.

```bash
scutil --dns | grep 'nameserver\[' | sort -u
```

**[mac]** Lists the resolvers macOS knows about. `1.1.1.1` and `1.0.0.1` from your config should be among them. macOS keeps several resolver sections (for the tunnel, for the Wi-Fi, for local names). While the tunnel is up, its resolvers handle ordinary lookups. 4.4 proves which resolver is really answering.

---

## 4.4 DNS leak test

A DNS leak means your traffic goes through the tunnel but your DNS queries don't ([Part 1.5](01-how-vpns-work.md#dns-leaks)). Leak tests work by making you look up unique, random names under the tester's own domain. The tester's authoritative nameserver then sees **which resolver IPs** asked for those names.

```bash
dig +short whoami.akamai.net
```

**[mac]** Must now return a **Cloudflare**-owned address (the resolver in your config), not your ISP's or the one from 4.1.

```bash
curl -s "https://ipinfo.io/$(dig +short whoami.akamai.net | head -1)/org"; echo
```

**[mac]** Looks up who owns that resolver address. Expect something like `AS13335 Cloudflare, Inc.`

```bash
dig @1.1.1.1 whoami.cloudflare ch txt +short
```

**[mac]** Asks Cloudflare's resolver which source address your query came from. It must be `<SERVER_PUBLIC_IP>`. That proves the DNS query left through the tunnel: Cloudflare saw it arrive from your server, not from your ISP.

In the browser:

- <https://www.dnsleaktest.com> → **Extended test**. Every listed server should belong to Cloudflare (or whatever resolver you configured). **Any server from your ISP is a leak.**
- <https://browserleaks.com/dns> gives a second opinion.

> **Browsers with their own DNS.** If your browser's "secure DNS" (DNS over HTTPS) setting is on, the browser bypasses the system resolver and the test shows *that* provider instead. It's encrypted, so your ISP doesn't see it, but it isn't the resolver your VPN config chose either. For a clean test, set the browser to use the system's DNS, then decide which behaviour you want.

---

## 4.5 IPv6 leak test

Your client config sends `::/0` into the tunnel. The server has no IPv6 (on the reference setup), so IPv6 traffic should be dropped there, and apps fall back to IPv4 through the tunnel ([Part 1.5](01-how-vpns-work.md#ipv6-leaks)).

```bash
curl -6 -s --max-time 5 https://api6.ipify.org || echo "no IPv6 path (good)"
```

**[mac]** `api6.ipify.org` has only an IPv6 (AAAA) address. With the tunnel on, this must **fail** (curl exits with code 6 or 28, and the message prints). If it prints your IPv6 address from 4.1, IPv6 is leaking around the tunnel.

> **Why not `curl -6 ifconfig.co`?** On a Mac with no global IPv6 address, the system resolver can hand curl **IPv4-mapped** addresses (`::ffff:a.b.c.d`) for a name that has both A and AAAA records. curl accepts them as "IPv6", the connection really goes over IPv4 (through the tunnel), and it prints your server's **IPv4** address. That's not a leak, but it looks as if IPv6 worked. A host with *only* IPv6 addresses avoids the trap. (Seen on the reference Mac: `curl -6 -v` showed `Trying [::ffff:…]`.)

In the browser, open <https://test-ipv6.com>. Expected with an IPv4-only server: your IPv4 address is the server's, and no IPv6 address is detected. A low score is fine here. What matters is that **no IPv6 address from your ISP** appears.

Honest caveat: on the reference setup, neither the home network nor the server had IPv6, so these tests showed "no IPv6", but they couldn't have shown a leak either. Repeat them on a network that has IPv6 (many mobile networks do, so a phone hotspot is a good test).

If IPv6 leaks:

1. Check that the tunnel's `AllowedIPs` still contains `::/0`: select `wg-vpn` in the app and click **Edit**.
2. If it still leaks, turn IPv6 off for the network service as a stop-gap:

```bash
networksetup -setv6off Wi-Fi
```

**[mac]** Disables IPv6 on the Wi-Fi service. Undo it with `networksetup -setv6automatic Wi-Fi`. (`networksetup -listallnetworkservices` shows the exact service names.)

**WebRTC.** Browsers can reveal local and public addresses to websites through WebRTC, the API behind video calls. Check <https://browserleaks.com/webrtc>: with a full tunnel, the only *public* address shown should be your server's. Seeing `10.8.0.2` or your LAN address there is normal: those are private addresses, not your public identity.

---

## 4.6 Handshake and traffic on the server

```bash
ssh vpn
```

**[mac]** Logs in to the server through the tunnel. Run the commands below there.

```bash
sudo wg show
```

**[server]** For the `mac` peer: `endpoint` is your current public address and port, `latest handshake` stays under about 2–3 minutes (WireGuard renegotiates session keys every 2 minutes while packets flow, and the keepalive keeps them flowing), and `transfer` grows in both directions.

```bash
sudo wg-status.sh
```

**[server]** The same, one line per peer, with names ([Part 3.4](03-mac-client.md#34-a-status-command-on-the-server)).

```bash
sudo watch -n 2 wg show wg0 transfer
```

**[server]** Live byte counters for each peer, refreshed every 2 seconds. Start a video on your Mac and watch the received bytes jump. Leave it with Ctrl-C.

```bash
sudo tcpdump -ni "$(ip -o -4 route show to default | awk '{print $5}')" udp port 51820 -c 10
```

**[server]** Captures 10 WireGuard packets on `<WAN_IF>` and exits. Each line shows your Mac's public address and the server talking over UDP 51820, and nothing about what's inside: this is everything your Wi-Fi and ISP can see. Your SSH session itself travels through the tunnel, so there's always traffic to capture.

---

## 4.7 MTU through the tunnel

[Part 1.2](01-how-vpns-work.md#why-mtu-matters) explained why the tunnel MTU is 1420: every inner packet gets up to 80 bytes of outer headers, and the outer packet must fit the path's MTU (usually 1500). Now measure it.

`ping -D` sets the "don't fragment" (DF) bit, so a packet that's too big for some link is dropped (with an ICMP error, if the network sends one) instead of being split into fragments. `-s` sets the ICMP payload size. The packet on the wire is 28 bytes bigger: 20 bytes of IPv4 header plus 8 bytes of ICMP header.

```bash
ping -D -s 1392 -c 3 10.8.0.1
```

**[mac]** Sends 1420-byte packets (1392 + 28) through the tunnel to the server, with DF set. All three replies arriving means full-size tunnel packets cross your internet path intact. Each one travels as a 1480-byte outer IPv4 packet (1420 + 60), within the usual 1500.

On the reference setup, all three replies came back, at about 90 ms each.

```bash
ping -D -s 1393 -c 3 10.8.0.1
```

**[mac]** One byte more than the tunnel MTU. This should fail with `sendto: Message too long`. That isn't a network problem: your Mac's own `utun` interface has MTU 1420 and refuses to send the packet. It confirms the tunnel's MTU, nothing more.

If the 1392-byte ping **fails** but smaller ones work (try `-s 1200`), some link between your Mac and the server is smaller than 1500 bytes. PPPoE broadband and some mobile networks are typical. The symptom in daily use is "small pages load, big downloads stall". [Part 7.5](07-troubleshooting.md#75-mtu-problems-in-depth) shows how to find your path MTU and fix it.

---

## 4.8 Speed and latency

A full tunnel sends everything via your server, so every connection gets the extra round trip to the server's region. Run each test with the tunnel **off** and **on**:

| Test | Command or site | Tunnel off | Tunnel on |
|---|---|---|---|
| Latency to Cloudflare | `ping -c 20 1.1.1.1 \| tail -1` | | |
| Latency to the server through the tunnel | `ping -c 20 10.8.0.1 \| tail -1` | n/a | |
| Apple's capacity and responsiveness test | `networkQuality -v` | | |
| Browser speed test | <https://speed.cloudflare.com> or <https://fast.com> | | |
| Tunnel-only throughput | iperf3 (below) | n/a | |

```bash
ping -c 20 10.8.0.1 | tail -1
```

**[mac]** The round-trip time to the server through the tunnel. That's roughly the latency the VPN adds to every connection. It depends heavily on your ISP's international routing, so measure it rather than guessing from the map.

Example from the reference setup (the network path in the README's [tested-on table](../README.md#tested-on)): `ping 1.1.1.1` took about 5 ms with the tunnel off and about 93 ms with it on, and the tunnel round trip was about 90 ms. Downloads were about 29 Mbit/s either way.

### Measure the tunnel itself with iperf3 (optional)

iperf3 measures throughput between two machines you control. Here that's your Mac and the server, through WireGuard, without any website in between.

The server's firewall rejects everything not explicitly allowed, including iperf3's port, TCP 5201. You'll open it **only from the tunnel**, only in memory, and with a timer that closes it again in case you forget.

```bash
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y iperf3
```

**[server]** Installs iperf3 without prompts. The default answer to "start iperf3 as a daemon?" is no, so nothing stays listening. `systemctl is-enabled iperf3` should print `disabled`.

```bash
sudo systemd-run --unit=iperf-revert --on-active=15min iptables -D INPUT -i wg0 -p tcp --dport 5201 -j ACCEPT
```

**[server]** Arms a one-off timer that deletes the temporary rule (next command) after 15 minutes. Arm it **before** you open the port.

```bash
sudo iptables -I INPUT 1 -i wg0 -p tcp --dport 5201 -j ACCEPT
```

**[server]** Allows TCP 5201, but only for packets arriving on `wg0`, through the tunnel. The rule lives in memory: `rules.v4` doesn't change, and a reboot removes it too. Adding one ACCEPT rule can't lock you out, so the timer is all the rollback this needs. If your provider has a cloud firewall, it needs no change either: on the internet, this traffic is just more UDP 51820.

```bash
iperf3 -s -B 10.8.0.1 -1
```

**[server]** Starts an iperf3 server on the tunnel address that exits after one test. It keeps the terminal busy, so use a second SSH session (`ssh vpn`) for the other server commands.

```bash
brew install iperf3
```

**[mac]** Installs the iperf3 client.

```bash
iperf3 -c 10.8.0.1 -t 10 -R
```

**[mac]** Measures download speed (server → Mac, `-R` = reverse) for 10 seconds. Then start `iperf3 -s -B 10.8.0.1 -1` on the server again, and run the same command without `-R` to measure upload.

```bash
iperf3 -c 10.8.0.1 -t 10 -P 4
```

**[mac]** Upload again with 4 parallel TCP streams (start the server side again first). Compare it with the single-stream result (see "How to read the results" below).

```bash
sudo iptables -D INPUT -i wg0 -p tcp --dport 5201 -j ACCEPT
```

**[server]** Removes the temporary rule.

```bash
sudo systemctl stop iperf-revert.timer
```

**[server]** Cancels the timer, which isn't needed any more.

```bash
sudo iptables -S INPUT | grep 5201
```

**[server]** No output means the port is closed again. You can leave iperf3 installed (it doesn't listen unless you start it) or remove it with `sudo apt-get purge -y iperf3`.

On the reference setup, iperf3 measured about 30 Mbit/s through the tunnel in both directions.

### How to read the results

- **Tunnel throughput much lower than your no-VPN speed test.** The bottleneck is usually the path between you and the server (your ISP's international capacity and routing) or an MTU problem ([Part 7.5](07-troubleshooting.md#75-mtu-problems-in-depth)), not WireGuard: even one small VPS core can encrypt far more than a typical home connection carries. To rule out the server's own uplink, test an upload from the server directly, e.g. `curl -s -o /dev/null -w '%{speed_upload}\n' --data-binary @<FILE> https://speed.cloudflare.com/__up` with some file of a few MB as `<FILE>`. It prints bytes per second and should be far faster than your home line.
- **Local vs international speed.** Without the VPN, a speed test often answers from a server in your own country. With it, everything crosses the international link to your VPS. Many ISPs give more bandwidth locally than internationally (in Bangladesh, for example, local traffic is often sold separately as "BDIX" speed). So a lower result through the VPN may simply be your international speed. Check your plan before blaming the VPN. On the reference setup, an upload test without the VPN to a Cloudflare node in the same city reached 46–48 Mbit/s, while everything through the tunnel stayed near 30. That points at the international link, though it wasn't confirmed with the ISP.
- **The `Retr` column.** `Retr` counts TCP segments the sender had to send again. A burst in the first 1–3 seconds that then drops to about 0 is normal **slow-start overshoot**. TCP doubles its congestion window (`Cwnd`) every round trip until it overshoots the path's bandwidth-delay product (BDP = bandwidth × round-trip time, e.g. 30 Mbit/s × 0.09 s ≈ 340 KB). A buffer somewhere on the path overflows, packets are dropped, and TCP backs off. Once `Cwnd` settles near the BDP, retransmits should be close to zero. Retransmits that stay high through the whole test point to real packet loss.
- **One stream vs several.** If one stream already reaches your line's speed, more streams add nothing. They compete for the same bottleneck and may even get *less*, with more retransmits. If several streams together are much faster than one, each single connection is limited by round-trip time and loss rather than by capacity.
- **Browser speed tests can understate upload through a distant VPN.** Tests built from many short transfers mostly measure slow start at a high round-trip time, so they report less than one long transfer would. Trust iperf3, or one long upload, instead.
- **Websites feel slower, but iperf3 is fine.** That's distance: a site hosted near you is now reached via your server's region and back, and every one of the many small requests a modern page makes pays that extra round trip. It's the inherent cost of a full tunnel. A split tunnel ([Part 1.5](01-how-vpns-work.md#full-vs-split-tunnel)) is the trade-off if it matters to you.
- **WireGuard's own overhead is small:** 60 bytes per full-size packet with an IPv4 outer header, about 4 %.
- **Server TCP tuning doesn't speed up your browsing.** The VPN server only *forwards* your packets. TCP congestion control runs end to end, between your Mac and the website. Tuning the server's TCP stack (switching to BBR, for example) only affects connections the server itself makes, such as iperf3, not your browsing through it.

---

## 4.9 The checklist

| # | Check | How | Pass |
|---|---|---|---|
| 1 | Public IPv4 is the server's | `curl -4 -s https://ifconfig.me` | `<SERVER_PUBLIC_IP>` |
| 2 | Default traffic uses the tunnel | `route -n get 1.1.1.1` | `interface: utunN` |
| 3 | Traffic to the server's public IP also uses the tunnel | `route -n get <SERVER_PUBLIC_IP>` | `utunN` (see 4.3: test "from outside" with the tunnel off) |
| 4 | DNS goes through the tunnel | `dig @1.1.1.1 whoami.cloudflare ch txt +short` | `<SERVER_PUBLIC_IP>` |
| 5 | No DNS leak | `dig +short whoami.akamai.net`, dnsleaktest.com extended | Only your configured resolver (Cloudflare) |
| 6 | No IPv6 leak | `curl -6 -s --max-time 5 https://api6.ipify.org`, test-ipv6.com | Fails / no ISP IPv6 address |
| 7 | Handshake fresh | `ssh vpn 'sudo wg-status.sh'` | Under about 3 minutes |
| 8 | Traffic both ways | `ssh vpn 'sudo wg show wg0 transfer'` | Both counters grow |
| 9 | Full-size packets fit | `ping -D -s 1392 -c 3 10.8.0.1` | 3 replies |
| 10 | Speed acceptable | the table in 4.8 | Your judgement |

Re-run it after any change: a new server or IP, a firewall or `wg0.conf` change, a macOS or WireGuard app update, or a new network you use often.

---

## Checkpoint

All ten checks pass, and you have a filled-in tunnel off/on table to compare against later.

The quick version, from your Mac:

```bash
curl -4 -s https://ifconfig.me; echo; dig @1.1.1.1 whoami.cloudflare ch txt +short; route -n get 1.1.1.1 | grep interface; ping -D -s 1392 -c 3 10.8.0.1 | tail -2
```

**[mac]** Should print `<SERVER_PUBLIC_IP>` twice (the second time in quotes), `interface: utunN`, and `3 packets received` with the round-trip times.

This is a good place to stop for the day: you have a working, verified VPN. [Part 5](05-hardening.md) changes how you reach the server over SSH, so start it with fresh eyes.

### Self-test (answers in [answers.md](answers.md#part-4))

1. `curl -4 https://ifconfig.me` shows your server's IP, but dnsleaktest.com lists your ISP's resolvers. Give two possible causes.
2. With the tunnel up, `route -n get <SERVER_PUBLIC_IP>` shows `utun`. Why don't WireGuard's own encrypted packets loop back into the tunnel, and what does this mean for an `ssh` to the server's public IP?
3. What does `dig +short whoami.akamai.net` tell you, and why is it useful for leak testing?
4. To run iperf3 through the tunnel, you added an iptables rule on the server, but changed nothing in your provider's cloud firewall (if it has one). Why wasn't a cloud firewall change needed?
5. iperf3 through the tunnel measures 80 Mbit/s and a speed test without the VPN 90 Mbit/s, but some websites feel much slower with the VPN on. What's the likely explanation?

[← Part 3](03-mac-client.md) · [Course home](../README.md) · [Next: Part 5, hardening →](05-hardening.md)
