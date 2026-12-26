# Self-test answers

[← Part 9](09-next-steps.md) · [Course home](../README.md)

Each part's self-test questions, answered. Try them before you open an answer.

[Part 1](#part-1) · [Part 2](#part-2) · [Part 3](#part-3) · [Part 4](#part-4) · [Part 5](#part-5) · [Part 6](#part-6) · [Part 7](#part-7) · [Part 8](#part-8) · [Part 9](#part-9)

## Part 1

<details><summary>1. With HTTPS but no VPN, what can your ISP still learn?</summary>

Any three of: every destination IP address and port, with timestamps; the DNS names you look up (DNS is plaintext by default); the site names in the TLS SNI field; the volume and timing of your traffic; the full contents of any plain-HTTP traffic. It can't see page contents, URL paths, cookies or form data inside HTTPS.
</details>

<details><summary>2. Why is the tunnel MTU 1420 and not 1500?</summary>

Each inner packet is wrapped in an outer IP header, a UDP header, a WireGuard header and an authentication tag: 60 bytes with an IPv4 outer packet, 80 with IPv6. The outer packet has to fit the path's usual 1500-byte MTU, so 1500 − 80 = 1420 is safe either way.
</details>

<details><summary>3. A packet decrypted with the Mac's key has inner source 10.8.0.50. What happens, and why does it matter for firewall rules?</summary>

It's dropped. Cryptokey routing checks the *inner source IP* of every decrypted packet against the AllowedIPs of the peer whose key decrypted it. The Mac's AllowedIPs on the server is `10.8.0.2/32`, so `10.8.0.50` is rejected. The consequence: a packet that reaches `wg0` with source `10.8.0.2` can only have come from the holder of the Mac's private key. So a firewall rule that matches tunnel addresses (like "SSH only through the tunnel" in Part 5) is tied to a key, not just to an address anyone could forge.
</details>

<details><summary>4. Why can't a hotel Wi-Fi attacker impersonate your WireGuard server?</summary>

Your Mac's config already holds the server's static public key. Completing the handshake requires the matching **private** key, which never leaves the server. Data packets are authenticated (AEAD), so any modification is detected and the packet is dropped. The attacker can only drop or delay packets: a denial of service, not interception.
</details>

<details><summary>5. IPv4 shows the server's IP, but a test site shows your ISP's IPv6 address. Why, and how do you fix it?</summary>

An IPv6 leak: the tunnel captures only IPv4, so connections to IPv6-capable sites go straight out over your ISP's IPv6. Add `::/0` to the client's AllowedIPs (`AllowedIPs = 0.0.0.0/0, ::/0`, as in Part 3). IPv6 traffic then goes into the tunnel; if the server has no IPv6 it's dropped there, and apps fall back to IPv4.
</details>

## Part 2

<details><summary>1. No handshake: tcpdump shows nothing arriving (A), or packets arriving with ICMP errors going back (B). Which firewall is responsible?</summary>

**A:** something *before* the VM: a provider's cloud firewall, if there is one (or the packets never left the Mac, or went to the wrong address). A packet blocked outside the VM never reaches its interface, so `tcpdump` can't see it. **B:** the **OS firewall**. The packets reached the VM, and the INPUT chain's final `REJECT --reject-with icmp-host-prohibited` answered each one with an ICMP error instead of passing it to WireGuard. Check that the UDP 51820 ACCEPT rule exists and sits above the REJECT. In both cases the Mac shows bytes sent and nothing received.
</details>

<details><summary>2. Why are the FORWARD and NAT rules in PostUp/PostDown, and what goes wrong with <code>netfilter-persistent save</code> while wg0 is up?</summary>

They only make sense while `wg0` exists, so they're created and removed together with it, and they sit next to the WireGuard config they belong to. `netfilter-persistent save` dumps *all* live rules, including the PostUp ones, into `rules.v4`. At the next boot they'd be loaded from the file **and** added again by PostUp, giving duplicates. PostDown removes only one copy, so stale rules stay behind even with WireGuard stopped.
</details>

<details><summary>3. You changed the interface name in the MASQUERADE lines, ran <code>restart</code>, and now have two MASQUERADE rules. Why, and what order avoids it?</summary>

`restart` is *down* then *up*, and `wg-quick down` reads the PostDown lines from the **edited file on disk**. Its MASQUERADE PostDown now tries to delete a rule with the *new* interface name, which doesn't exist. The delete fails, `wg-quick` aborts at the failing hook, and the *old* MASQUERADE rule stays. Then *up* adds the new one, so you have two. The fix is **stop → edit → start**: stop with the old file (PostDown deletes exactly the rules PostUp created), edit, then start with the new file. Afterwards, `iptables -t nat -S POSTROUTING | grep -c MASQUERADE` must print `1`.
</details>

<details><summary>4. Why does the server's peer have no Endpoint, and how does the server know where to send the Mac's packets?</summary>

The Mac moves between networks and sits behind NAT or CGNAT, so it has no fixed address the server could connect to. The server learns the Mac's current public IP and port from the outer source address of the most recent **authenticated** packet (roaming) and sends replies there. The Mac's `PersistentKeepalive` keeps that NAT mapping open, so the server can still reach it after a quiet period.
</details>

<details><summary>5. Why set <code>MTU = 1420</code> explicitly when wg-quick would pick 1420 on a 1500-byte NIC, and what goes wrong with 9000-byte frames?</summary>

Without the line, `wg-quick` uses the outgoing interface's MTU minus 80, so the tunnel MTU would depend on the server's network card. With jumbo frames (MTU 9000) it would choose 8920. The server would then send packets of up to 8920 bytes into the tunnel, each becoming an outer UDP packet far larger than the 1500 bytes the internet path carries. Those get fragmented, and fragments are often dropped, so the tunnel handshakes and pings fine but stalls on large transfers. Setting 1420 explicitly keeps the outer packets within 1500 bytes (1420 + 80 worst case) whatever the NIC.
</details>

## Part 3

<details><summary>1. Why does the Mac's config need <code>PersistentKeepalive</code>, but the server's peer entry doesn't?</summary>

The Mac sits behind NAT (its router, sometimes also the ISP's CGNAT), which forgets an idle UDP mapping after a timeout. After that, packets from the server can't get back in. An empty packet from the Mac every 25 seconds keeps the mapping alive. The server has a fixed public address that the Mac can always reach, so nothing needs to be kept open on its side. And the server couldn't start contact anyway: it only learns where the Mac is from the Mac's own packets.
</details>

<details><summary>2. The server no longer has <code>mac.key</code>. Why does the tunnel still work, and what does the server still hold?</summary>

The private key is only needed by the side that proves it *is* the Mac, which is the Mac. To recognize the Mac, the server needs its **public** key (and the shared PSK), and both are in `wg0.conf`, with copies kept as `clients/mac.pub` and `clients/mac.psk`. Deleting the private key from the server means a server compromise or a careless backup can't hand someone your Mac's identity.
</details>

<details><summary>3. With <code>DNS = 1.1.1.1, 1.0.0.1</code>, who sees your DNS queries? What if <code>AllowedIPs</code> were only <code>10.8.0.0/24</code>?</summary>

With the full tunnel, the queries travel inside the tunnel to the server, which forwards them to Cloudflare. Your Wi-Fi and ISP see only encrypted UDP. Cloudflare sees the queries (coming from your server's IP), and your VPS provider could see them leave the server, because classic DNS is plaintext. With `AllowedIPs = 10.8.0.0/24`, `1.1.1.1` is outside the tunnel, so the queries go **directly** from your Mac to Cloudflare in plaintext: your local network, your ISP and Cloudflare can all see them. That's a DNS leak caused by a split tunnel.
</details>

<details><summary>4. One character of the server's <code>PublicKey</code> is wrong in the Mac's config. What do you see?</summary>

**Mac:** the tunnel shows as active, but there's never a handshake. The app shows data sent and nothing received, and its log shows the handshake being retried every few seconds. **Server:** `tcpdump` shows the Mac's handshake initiations arriving on UDP 51820, but WireGuard silently ignores them: each initiation is built for the server's public key (including a check value computed from it), and with the wrong key the server can't verify or decrypt it. `wg show` shows no handshake for the peer and no new endpoint. WireGuard never answers a packet it can't authenticate, so the server gives the Mac no error to go on.
</details>

<details><summary>5. The Mac's <code>Address</code> is <code>10.8.0.5/32</code>, but the server's <code>AllowedIPs</code> for it is <code>10.8.0.2/32</code>. Handshake yes, websites no. Why?</summary>

The handshake checks only keys, so it succeeds. But after decrypting each data packet, the server checks its inner source address against the AllowedIPs of the peer whose key decrypted it (cryptokey routing). `10.8.0.5` isn't in `10.8.0.2/32`, so every packet is dropped. In the other direction, the server would route replies for `10.8.0.5` nowhere, because no peer claims that address. Fix it by making the two match.
</details>

## Part 4

<details><summary>1. Your IP is the server's, but dnsleaktest.com shows your ISP's resolvers. Two possible causes?</summary>

Any two of: the client config has no `DNS =` line, so macOS keeps the Wi-Fi's resolver; the configured DNS server is outside AllowedIPs (only possible in a split tunnel); something else overrides the system's DNS, such as a browser's own "secure DNS" setting, another VPN or a security tool; a network-specific resolver configuration on the Mac taking priority for some names.
</details>

<details><summary>2. The route to the server's public IP shows <code>utun</code>. Why no loop, and what does it mean for SSH?</summary>

The encrypted packets are addressed to the server's public IP. If they were routed into the tunnel, each would be encrypted again and sent back into the tunnel, and nothing would ever leave the Mac. Systems avoid this in different ways. Linux `wg-quick` marks WireGuard's own packets and sends them through a separate routing table. The macOS app runs as a Network Extension, and the system sends the extension's own packets out through the physical interface regardless of the routing table, so the table can point the server's IP at `utun` without a loop. (That's the best understanding of the mechanism. The observed effect is that the route shows `utun` and the VPN works.)

For SSH: every *other* connection to the server's public IP goes through the tunnel and arrives on the server's `wg0`. So after Part 5.2 limits SSH to `wg0`, `ssh` to the public IP still works while the tunnel is on. To test what the internet sees, switch the tunnel off first.
</details>

<details><summary>3. What does <code>dig +short whoami.akamai.net</code> tell you?</summary>

Akamai's nameserver answers with the IP address of the **recursive resolver** that asked it. So it shows which resolver your queries really go through (your ISP's, or Cloudflare's), from the terminal, without trusting a web page. If it returns an address that belongs to your ISP while the tunnel is on, you have a DNS leak.
</details>

<details><summary>4. Why didn't iperf3 need a cloud firewall change?</summary>

The iperf3 traffic travels inside the tunnel. On the internet it's just more encrypted UDP to port 51820, which any cloud firewall in front of the server already allows. Only after decryption does it appear as TCP 5201, on `wg0`, inside the VM, where only the server's own firewall (the iptables INPUT chain) sees it. So one iptables rule was enough, and limiting it to `-i wg0` keeps it closed to the internet.
</details>

<details><summary>5. iperf3 gives 80 Mbit/s through the tunnel, 90 without the VPN, yet some websites feel much slower. Why?</summary>

Throughput isn't the problem; **latency** is. Sites hosted near you are now reached via the server's region and back, and CDNs may pick a server near your VPS (based on its IP or your resolver's location) instead of one near you. A modern page makes many small requests, and each pays the extra round-trip time. That's the inherent cost of a full tunnel. A split tunnel for local services is the trade-off, if it matters.
</details>

## Part 5

<details><summary>1. <code>50-cloud-init.conf</code> says <code>PasswordAuthentication yes</code>, your <code>99-hardening.conf</code> says <code>no</code>, and passwords still work. Why?</summary>

sshd reads the drop-ins in `/etc/ssh/sshd_config.d/` in alphabetical order, and for most options **the first value it reads wins**. `50-cloud-init.conf` comes before `99-hardening.conf`, so `yes` wins and your `no` is silently ignored. `sudo sshd -T | grep passwordauthentication` would have shown it: it prints the effective value, not what any one file says. The fix is to name your file so it sorts first, such as `10-hardening.conf`, then `sudo sshd -t` and `sudo systemctl restart ssh`, and test a password login from a second session: it must fail with `Permission denied (publickey)`.
</details>

<details><summary>2. After 5.2, a <code>wg0.conf</code> edit breaks WireGuard and no revert timer is armed. How do you get back in?</summary>

SSH is accepted only on `wg0`, so with WireGuard down there's no SSH at all. Use the provider's **rescue mode**: it boots a temporary system with your server's disk attached. Mount the disk, then either fix `etc/wireguard/wg0.conf` on it (or copy back a `wg0.conf.bak` if one is still there), or, as a temporary measure, remove `-i wg0` from the SSH rule in `etc/iptables/rules.v4`. Boot normally, check `wg-quick@wg0` is active and the MASQUERADE count is `1`, and undo any temporary firewall change with the safe procedure. If your provider has only a web console, log in there with the root password you set for it in 5.2. Next time, arm the timer first.
</details>

<details><summary>3. Why must the REJECT line come after the existing PostUp lines, and why stop WireGuard before swapping in the edited file?</summary>

PostUp commands run in order, and each `iptables -I FORWARD 1` puts its rule at the very top, so the last one inserted ends up first. The REJECTs for the private, CGNAT and link-local ranges must be checked **before** the general `wg0 → <WAN_IF>` ACCEPT, so they have to be inserted last. (The comma-separated `-d` list becomes one rule per range; their order among themselves doesn't matter.)

`wg-quick down` runs the PostDown lines of the file **as it is on disk at that moment**, not the file `up` used. Edit in place and restart, and the new PostDown tries to delete REJECT rules that were never added. That `iptables -D` fails, `wg-quick` stops at the first failing hook, and any later PostDown lines (with a different line order, the MASQUERADE delete) never run, so the next `up` leaves duplicates. Stopping with the old file, then swapping, then starting keeps PostDown exactly matched to what PostUp added.
</details>

<details><summary>4. Mac stolen vs. a backup of <code>/etc/wireguard</code> leaked: which keys change?</summary>

**Mac stolen:** the Mac's WireGuard key and its PSK (remove its `[Peer]` block), and the Mac's SSH key (remove its line from `authorized_keys`). The server key never lived on the Mac, so it can stay. (Once you keep encrypted backups on the Mac, Part 6, that changes if the Mac was stolen unlocked: see Part 6, question 5.) If the Mac was your only peer and only SSH key, you do this through rescue mode. **Backup leaked:** the **server's** private key is exposed, so anyone with a position on the network path could pose as your server. Rotate it and update `PublicKey` on the Mac. Rotate the PSK too, plus any client private key the backup contained. Then delete everything that still holds the old keys (`.bak` copies, older backups), or the next leak exposes them again. Past traffic stays safe in both cases: session keys come from ephemeral keys that were never stored (forward secrecy).
</details>

<details><summary>5. A new kernel is installed but <code>uname -r</code> shows the old one. Why?</summary>

A kernel is loaded only at boot; installing a package just puts the new one on disk. unattended-upgrades then creates `/var/run/reboot-required`, and because `Automatic-Reboot` is `"true"`, it reboots at `Automatic-Reboot-Time`, in the server's timezone (UTC in this course). Until then the old kernel keeps running. You can also reboot by hand at a moment that suits you.
</details>

## Part 6

<details><summary>1. A rebuild on a new IP works after editing only <code>Endpoint</code>. Which restored files made that possible, and why not after a compromise?</summary>

`/etc/wireguard/`: above all `server.key` (inside `wg0.conf` as `PrivateKey`), so the server's public key, the one in the Mac's config, stays the same; and the `[Peer]` block with the Mac's public key, PSK and `AllowedIPs`, so the server still recognizes the Mac. Everything a handshake checks is unchanged, and only the address the Mac sends to is new. After a **compromise**, the attacker may have copied that private key, so restoring it would bring back a key someone else holds: they could pose as your server. Then you build fresh from Part 2 with new keys and use the backup only as a reference.
</details>

<details><summary>2. Why does the server push a ping instead of Healthchecks probing UDP 51820?</summary>

WireGuard never answers a packet that doesn't come from a known key, so a probe from outside gets the same silence from a working server as from a dead one. A job *on* the server can check the real state (service active, interface present) and report it: a success ping when it's up, `/fail` when it isn't. If the whole server is down, the missing ping is itself the alert, after the period plus grace time.
</details>

<details><summary>3. Outbound-only plan, 10 GB downloaded through the VPN: how much outbound does the provider see?</summary>

Roughly **10.4 GB**. The download arrives at the server from the websites (inbound, not counted on this plan), and then the server sends it again, encrypted, to your Mac. That second leg is outbound traffic on the WAN interface, plus WireGuard's overhead of 60 bytes per packet, about 4 % on full-size packets. So on a VPN server, everything you download counts against an outbound allowance too, and everything you upload as well (it leaves towards the internet).
</details>

<details><summary>4. Why run the monthly upgrade as a <code>systemd-run</code> job?</summary>

Your SSH session runs through the tunnel, so it depends on the server's networking. If it drops while `dpkg` is unpacking or configuring, apt gets a hangup signal and can leave packages half-configured. You'd then need `dpkg --configure -a`, and you might not be able to get back in to run it. A `systemd-run` unit belongs to systemd, not to your SSH session, so it finishes whether or not you stay connected. `--wait` only watches it, and its log stays in the journal (`journalctl -u apt-monthly`). The non-interactive options (`DEBIAN_FRONTEND=noninteractive`, `--force-confold`, a lock timeout) matter because nobody can answer a prompt inside the job.
</details>

<details><summary>5. Your Mac is stolen while unlocked. Why rotate the server key once you keep backups as in 6.1?</summary>

The backups in `~/vpn-backups` contain `/etc/wireguard`, including the server's private key, and the age identity that decrypts them sits on the same Mac (`~/.config/age/vpn-backup.key`). Encryption protects copies that leave the Mac, not someone who is *on* it. Whoever has the unlocked Mac can decrypt a backup and read the server key, so treat it as leaked: rotate it (5.6), create a new age identity and replace any backup copies stored elsewhere. With FileVault on and the Mac locked or off, the disk is unreadable, and the Mac's own keys are what you must rotate.
</details>

## Part 7

<details><summary>1. 148-byte packets arrive every 5 s, nothing goes back. Likely causes, and how to tell them apart?</summary>

The server can't or won't process the handshake initiation, so it stays silent. Either it doesn't accept the key: the Mac's public key isn't in a `[Peer]` block (a typo, or the app generated a new key), or the Mac has the wrong server `PublicKey`. Or the OS firewall **drops** the packets: `tcpdump` sees them before iptables does, so "arriving" proves nothing about acceptance. (A REJECT, like the final rule from Part 2, would send ICMP errors back, and so would a stopped `wg0`: you'd see those in the capture.) To tell them apart: watch the INPUT counters (`sudo iptables -L INPUT -v -n`). A DROP counter that rises with each attempt is the answer. Compare the app's **Public key** with `sudo wg show wg0 peers`, and turn on the debug log (7.3). With a key problem, WireGuard logs an invalid handshake initiation; with a DROP, it logs nothing, because the packets never reach it.
</details>

<details><summary>2. Echo requests leave &lt;WAN_IF&gt; with source 10.8.0.2. What's missing, and why no reply?</summary>

NAT: the MASQUERADE rule is missing, or it names the wrong interface. `10.8.0.2` is a private address. The provider's network may drop packets with that source, and even if one reaches `1.1.1.1`, the reply goes to `10.8.0.2`, an address that means nothing on the internet, so there's no route back to your server. Fix `<WAN_IF>` in `wg0.conf` and apply it with the stop → swap → start job (5.5). Flows that started during the outage may stay broken after the fix: see question 5.
</details>

<details><summary>3. Large downloads stall, search pages load. Why, and what first?</summary>

An MTU problem. Full-size packets plus WireGuard's 60–80 bytes of overhead are bigger than the smallest MTU on the path, and the ICMP "fragmentation needed" messages that would make senders shrink their packets get lost. Small exchanges fit, full-size TCP segments vanish. First lower the Mac's `MTU` (path MTU − 80, or 1280 to test). Its TCP connections then announce a smaller MSS, so websites send smaller segments too. If that's not enough, set the same `MTU` on the server's `wg0` with the safe procedure. On a provider with jumbo frames, also check that `wg0` really has 1420 and not 8920.
</details>

<details><summary>4. Simulation 2 shows 148 out, 92 in. Why did the server start the handshakes, why didn't the responses help, and what does 148 in, 92 out mean?</summary>

WireGuard's rule: a side that has sent data and heard nothing authenticated back for 15 seconds (10 s keepalive timeout + 5 s rekey timeout) starts a new handshake and retries about every 5 seconds. The server was still sending to the Mac, but its own DROP rule ate every incoming packet, so the server was the side that stopped hearing back. The Mac kept receiving the server's packets, so its timer never fired. The Mac's 92-byte responses did arrive at the network interface (that's why `tcpdump` shows them), but the DROP discarded them before WireGuard saw them. The reverse pattern, 148 in and 92 out, means the server accepted the Mac's key and answered, but the Mac can't validate the response: classically a `PresharedKey` mismatch, because the PSK is only mixed in at the response stage.
</details>

<details><summary>5. NAT is back, but a ping started during the outage never recovers, while an older ping never broke. Why?</summary>

NAT is decided **once, on a flow's first packet**, and stored in its conntrack entry. Later packets are translated by the entry, not by the rule. The ping started during the outage got an entry that says "no NAT": `conntrack -L` shows `[UNREPLIED]` and `dst=10.8.0.2` in the reply half. Each echo request resets the entry's 30-second idle timeout, so while the ping keeps running, the entry never expires and the rule is never consulted again. Restarting `ping` uses a new ICMP id, so it's a new flow, and it gets NATed. The older ping's entry was created while the rule existed (reply half `dst=<SERVER_PUBLIC_IP>`), so conntrack kept translating it with the rule gone. To fix this without waiting: `sudo conntrack -D -s 10.8.0.2 -q 10.8.0.2 -p icmp` (or `-p udp`). It matters for UDP apps that keep one source port, such as games and video calls.
</details>

## Part 8

<details><summary>1. Why bind AdGuard Home to 10.8.0.1, what boot-order problem does it create, and why no BindsTo=?</summary>

Bound to the tunnel address, the resolver and the dashboard are reachable only through the VPN. There's no open resolver on the internet for attackers to abuse, and no clash with `systemd-resolved` on `127.0.0.53:53`. But `10.8.0.1` exists only once `wg0` is up, so AdGuard Home must start after WireGuard: `After=wg-quick@wg0.service` orders the start, and `Wants=wg-quick@wg0.service` also pulls WireGuard in if AdGuard Home is started alone.

The problem is only the **fresh bind at boot**: binding to an address the machine doesn't have fails with "cannot assign requested address". A socket that's already bound keeps working across a WireGuard stop and start (it receives nothing while the address is gone), so `BindsTo=`, which would stop AdGuard Home with WireGuard, isn't needed. The alternative, `net.ipv4.ip_nonlocal_bind=1`, lets the bind succeed early, but for every program on the server, and it hides real mistakes such as a typo in the address. The ordering fix is narrower.
</details>

<details><summary>2. The leak test shows only Cloudflare. Does that prove DoH? How do you check, and what plain DNS is still expected?</summary>

No. A leak test only sees *which* resolver asked its nameservers, not how your query reached that resolver. Plain UDP to `1.1.1.1` and DoH to `cloudflare-dns.com` look identical from there. Check on the wire instead: capture `port 53` on the server's internet-facing interface while you look up a few names through AdGuard Home, including one that can't be cached (8.9). Those names must not appear. The only plain port-53 traffic expected is the **bootstrap** lookups: AdGuard Home asking its bootstrap servers, by IP, for the addresses of its upstreams (`cloudflare-dns.com`, `dns.quad9.net`), because it can't use DoH to find out where to send DoH.
</details>

<details><summary>3. What do -i wg0, -d 10.8.0.1/32 and the TCP 53 rule each add?</summary>

`-i wg0` accepts only packets that came out of the tunnel, so the internet can't reach the resolver or the dashboard. `-d 10.8.0.1/32` also requires that they're addressed to the tunnel address. Without it, a client could reach the same ports on the server's public address through the tunnel; nothing listens there today, but if a later change made AdGuard Home listen on all addresses, `-d` would still keep that from being exposed. TCP 53 is needed because DNS falls back to TCP when an answer is too big for UDP: the server sets the "truncated" flag and the client retries over TCP (large DNSSEC answers, long record lists). With UDP only, those lookups would fail.
</details>

<details><summary>4. You ran -s install from the download directory, then deleted it. What happens, and why?</summary>

The installer writes the **current directory** into the systemd unit as `WorkingDirectory`, and AdGuard Home keeps its config and data there. Once the directory is gone, systemd can't change into it before starting the program, and the unit fails with `status=200/CHDIR`. `Restart=always` with `RestartSec=10` then retries every 10 seconds: a crash loop, and no DNS for any client using it. Fix: `sudo ./AdGuardHome -s uninstall`, then run the install again from inside `/opt/AdGuardHome`, and check `grep WorkingDirectory` in the unit.
</details>

<details><summary>5. Why not DNS = 10.8.0.1, 1.1.1.1 as a backup? What instead when AdGuard Home is down?</summary>

macOS doesn't strictly use the second resolver only when the first fails: it may send some queries to either one. Every query that goes to `1.1.1.1` bypasses the blocklist, so ads appear at random, and it's harder to tell whether AdGuard Home works at all. Keep one resolver and make its failure visible instead: `EXTRA_UNITS=AdGuardHome` makes the health check report it (6.2), and `monthly-check.sh` tests it. When it's down: check `dig @10.8.0.1 example.org` and the service's journal, and as a quick escape set the tunnel's `DNS = 1.1.1.1, 1.0.0.1` by hand until it's fixed, then switch back.
</details>

## Part 9

<details><summary>1. WireGuard is blocked on every port, other UDP works. What first, and why not Xray?</summary>

**AmneziaWG.** "Every port, but other UDP works" means the network recognizes WireGuard itself (DPI), not a port. AmneziaWG keeps WireGuard's design, performance and config style, a small step from what you run, while changing the packet patterns DPI looks for, and UDP is still allowed. Xray is heavier: a proxy platform over TCP with many settings and less efficient TCP-in-TCP tunnelling. It's meant for networks that block UDP entirely or let through only traffic that looks like HTTPS.
</details>

<details><summary>2. WireGuard on UDP 443 works on one network but not on another with DPI. Why?</summary>

The first network filters by **port**: it allows UDP 443 because HTTP/3 (QUIC) uses it, and never looks inside. The second **inspects the packets**. WireGuard's messages have fixed types and sizes (a 148-byte handshake initiation, a 92-byte response) and don't look like QUIC, so DPI recognizes them on any port. Changing the port hides nothing about the content; for that you need a protocol that changes how the packets look (9.1).
</details>

<details><summary>3. What does a Tailscale-style control plane add to plain WireGuard?</summary>

Identity (single sign-on users and groups instead of anonymous key files), automatic key distribution and rotation, coordination for NAT traversal so devices connect to each other directly in a mesh (with relays as fallback), central access rules, device management and approval, internal DNS names, and audit logs. WireGuard still carries the data.
</details>

<details><summary>4. Headscale instead of Tailscale's hosted control plane: what do you gain, and what do you take on?</summary>

You gain independence: no third party holds your device list and network map or decides which keys may join, and you aren't bound by a hosted plan's limits. You take on operating it: a server to keep up, update, secure and back up, much like the VPS in this course, and if it's down, new devices and key changes wait until it's back. Headscale implements a subset of Tailscale's features, so check that the ones you need are supported. The clients are the same official Tailscale apps.
</details>

[← Part 9](09-next-steps.md) · [Course home](../README.md)
