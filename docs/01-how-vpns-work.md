# Part 1: How VPNs work

[Course home](../README.md) · [Next: Part 2, server setup →](02-server-setup.md)

**What you'll do:** build a mental model of what a VPN does to a packet. By the end you can draw the full path of one packet from your Mac to a website, with and without the VPN, and say who can see what at each hop. Every later part relies on this vocabulary.

**Time:** 1–2 hours of reading, plus a few minutes trying commands.

**You need:** your Mac and Terminal. No server yet.

## Contents

- [1.1 A packet without a VPN](#11-a-packet-without-a-vpn)
- [1.2 Tunnelling and encapsulation](#12-tunnelling-and-encapsulation)
- [1.3 Encryption basics for VPNs](#13-encryption-basics-for-vpns)
- [1.4 How WireGuard works](#14-how-wireguard-works)
- [1.5 Full tunnel, split tunnel, leaks and kill switches](#15-full-tunnel-split-tunnel-leaks-and-kill-switches)
- [1.6 What a self-hosted VPN does and doesn't protect you from](#16-what-a-self-hosted-vpn-does-and-doesnt-protect-you-from)
- [1.7 The 60-second interview answer](#17-the-60-second-interview-answer)
- [Checkpoint](#checkpoint)

---

## 1.1 A packet without a VPN

### The pieces

| Concept | What it is | Where you meet it on your Mac |
|---|---|---|
| **IP address** | The "to" and "from" written on every packet. IPv4 is 32 bits (`203.0.113.7`), IPv6 is 128 bits (`2001:db8::7`). | `ifconfig en0` |
| **Private vs public IP** | Private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) can be reused inside any home or office and aren't routed on the internet. Public IPs are globally unique. | Your Mac probably has a `192.168.x.x` address |
| **Port** | A 16-bit number in the TCP or UDP header that identifies the application (443 = HTTPS, 53 = DNS). | `lsof -i -P` |
| **Routing table** | A list of rules: "for destinations matching this prefix, send to this next hop through this interface". The most specific match wins (*longest prefix match*). `default` (`0.0.0.0/0`) matches everything else. | `netstat -rn -f inet` |
| **NAT** | Network Address Translation. A router rewrites the private source IP and port to its own public IP and port on the way out, and remembers the mapping so it can send replies back. | Your home router does this |
| **CGNAT** | Carrier-grade NAT. Your ISP adds a *second* NAT layer, so even your router's "public" address is shared with other customers (often from `100.64.0.0/10`). Common on mobile networks and on many home broadband connections. | Your router's WAN address differs from what `curl ifconfig.me` shows |
| **DNS** | The internet's phone book. Before your Mac can send anything to `github.com`, it asks a *resolver* for that name's IP address. Classic DNS is plaintext, on UDP or TCP port 53. | `scutil --dns` |

Try these on your Mac now, with no VPN running. You'll run them again in Part 4 and compare.

```bash
netstat -rn -f inet | head -15
```

**[mac]** Shows your IPv4 routing table. The `default` line points at your Wi-Fi router.

```bash
route -n get 1.1.1.1
```

**[mac]** Asks the kernel which route, gateway and interface it would use to reach `1.1.1.1`. Today the answer is your router, through `en0` (or whichever interface is your Wi-Fi).

```bash
scutil --dns | grep 'nameserver\[' | sort -u
```

**[mac]** Lists the DNS resolvers macOS is using. Usually that's your router or your ISP's resolver.

```bash
curl -4 https://ifconfig.me; echo
```

**[mac]** Shows the public IPv4 address the internet sees for you, after all NAT layers.

### The journey

In the diagrams in this part, addresses from `203.0.113.0/24` and `198.51.100.0/24` are documentation ranges: they stand in for real public addresses.

```
 YOUR HOME                        YOUR ISP                    THE INTERNET
┌──────────────────┐     ┌──────────────────────────┐     ┌─────────────────┐
│ Mac 192.168.0.10 │     │ CGNAT 100.64.x.x -> pub  │     │ github.com      │
│        │         │     │ DNS resolver             │     │ 140.82.x.x      │
│        ▼         │     │ logs, DPI, routing       │     │                 │
│ Wi-Fi router     ├────►│                          ├────►│                 │
│ NAT #1           │     │ NAT #2                   │     │                 │
└──────────────────┘     └──────────────────────────┘     └─────────────────┘

 1. Mac asks DNS: "github.com?"  ──► ISP resolver (plaintext, the ISP sees the name)
 2. Mac sends TCP SYN: src 192.168.0.10:51234   dst 140.82.x.x:443
 3. Router NAT:        src 100.64.12.34:40001   dst 140.82.x.x:443
 4. ISP CGNAT:         src 203.0.113.45:61000   dst 140.82.x.x:443
 5. TLS handshake: the ClientHello carries SNI "github.com" (visible unless ECH is used)
 6. Encrypted HTTPS data flows; replies follow the NAT mappings back in reverse
```

**Analogy.** Sending a packet is like posting a letter. HTTPS puts the letter in a sealed envelope, but the envelope still shows the recipient's address (the destination IP). And before posting it, you asked the post office out loud for that address (DNS). Everyone who handles the envelope (the Wi-Fi owner, your ISP, transit networks) can read the outside.

### What your ISP (or the café Wi-Fi) can see without a VPN

| Visible | Not visible (with HTTPS) |
|---|---|
| Every destination IP and port, with timestamps and byte counts | Page contents, form data, passwords, cookies |
| Your DNS queries, if your Mac uses plaintext DNS (the default) | The URL path (`/user/settings`) |
| The site name in the TLS SNI field (most sites today) | The contents of encrypted DNS (DoH or DoT), if you've turned it on |
| Plain HTTP traffic, in full | |
| That you're online, when, and how much | |

---

## 1.2 Tunnelling and encapsulation

A **tunnel** carries one network's packets as the *payload* of another network's packets. "A packet inside a packet" is meant literally: your original IP packet becomes the encrypted contents of a new UDP datagram addressed to the VPN server.

### The virtual interface

When the VPN is up, the operating system gets a new network interface: `utunN` on macOS (for example `utun4`), `wg0` on the Linux server. It behaves like a network card, but there's no hardware behind it. Packets the kernel routes to it are handed to the VPN software, which encrypts them and sends them out through the *real* interface (`en0`) as UDP. Incoming UDP from the server is decrypted and handed back to the kernel as if it had arrived on `utun4`.

This is a **layer 3 (IP) tunnel**, called a TUN device. (A TAP device carries whole Ethernet frames instead. WireGuard doesn't do that.)

### Encapsulation, byte by byte

```
ORIGINAL (inner) packet your browser produces:
┌──────────────────────────────┬───────────────────────┬──────────────────────┐
│ IP header                    │ TCP header            │ TLS data (HTTPS)     │
│ src 10.8.0.2 dst 140.82.x.x  │ sport 51234 dport 443 │ ...                  │
└──────────────────────────────┴───────────────────────┴──────────────────────┘
                     │  routed to utun4 → WireGuard encrypts the WHOLE thing
                     ▼
WHAT ACTUALLY LEAVES YOUR MAC (outer packet):
┌─────────────────────────┬────────────┬──────────────────┬─────────────────────────────┬──────┐
│ IP header (20 B)        │ UDP (8 B)  │ WireGuard header │ ENCRYPTED inner packet      │ tag  │
│ src 192.168.0.10        │ sport rand │ (16 B): type,    │ (unreadable to anyone but   │ 16 B │
│ dst <SERVER_PUBLIC_IP>  │ dport 51820│ receiver index,  │  the server)                │      │
│                         │            │ counter          │                             │      │
└─────────────────────────┴────────────┴──────────────────┴─────────────────────────────┴──────┘
  overhead = 20 + 8 + 16 + 16 = 60 bytes with an IPv4 outer packet (80 bytes with IPv6)
```

At the server the reverse happens. It strips the outer IP and UDP headers, decrypts, and gets back the inner packet (`src 10.8.0.2 → dst 140.82.x.x`). Then it routes that packet to the internet. Because `10.8.0.2` is a private address, the server **NATs** it first: it rewrites the source to its own public IP, exactly as your home router does. On Linux this is one `iptables` rule (`MASQUERADE`), which you'll write in Part 2.

```
Mac ──[ISP sees: encrypted UDP to <SERVER_PUBLIC_IP>]──► VPS ──[plain IP, src = <SERVER_PUBLIC_IP>]──► github.com
```

**Analogy.** You put your sealed letter (addressed to GitHub) inside a second envelope: opaque, tamper-proof and addressed to a friend abroad. Your local post office only sees "letter to my friend". Your friend opens the outer envelope, crosses out your return address, writes their own, and posts the inner letter. Replies come to your friend, who wraps them and sends them back to you.

### Why MTU matters

Every link has a maximum packet size, the **MTU** (maximum transmission unit). It's usually 1500 bytes on Ethernet and Wi-Fi. The *outer* packet has to fit, so the inner packet can be at most 1500 − 60 = 1440 bytes with an IPv4 outer packet, or 1500 − 80 = 1420 with IPv6. WireGuard's usual tunnel MTU is **1420**, which is safe in both cases.

Example from the reference setup: watching the server's interface with `tcpdump`, the largest WireGuard data packets carried 1452 bytes of UDP payload. That's a 1420-byte inner packet plus 32 bytes of WireGuard header and tag.

Some links are smaller than 1500 (PPPoE broadband, some mobile networks). That's the root of the classic "some sites load, some hang" problem. Part 4 measures your path's MTU and Part 7 covers the fixes.

---

## 1.3 Encryption basics for VPNs

### Symmetric encryption: one shared key, fast

Both sides hold the **same** secret key, and it encrypts the bulk data. Modern VPNs use an **AEAD** cipher (Authenticated Encryption with Associated Data), which gives you:

- **Confidentiality**: nobody else can read the data.
- **Integrity and authenticity**: a 16-byte tag detects any modification, and a tampered packet is silently dropped.

WireGuard uses **ChaCha20-Poly1305**, which is fast in software even without AES hardware. IPsec and OpenVPN commonly use AES-GCM.

That leaves a problem: how do two machines agree on a shared key over a network that attackers can watch?

### Asymmetric (public-key) cryptography: a key pair

Each side has a **private key** (secret, never leaves the device) and a **public key** derived from it (safe to share). WireGuard uses **Curve25519**: a private key is 32 random bytes, and the public key is computed from it. Both are written as 44-character base64 strings.

### Key exchange: Diffie–Hellman

Elliptic-curve Diffie–Hellman (ECDH) lets two parties compute the **same shared secret** while only ever sending **public** values:

```
Mac:    secret a, public A = a·G            Server: secret b, public B = b·G
        sends A ───────────────────────────────►
        ◄─────────────────────────────── sends B
Mac computes a·B  ═══  b·A computed by the server  (same value; an eavesdropper who
                                                    saw only A and B can't compute it)
```

**Analogy (mixing paint).** We both start with the same public yellow paint. I add my secret red, you add your secret blue, and we swap the mixtures in public. I add my red to your mixture and you add your blue to mine, so we both end up with yellow + red + blue. An observer has yellow, yellow + red and yellow + blue, but "un-mixing" paint isn't feasible.

The shared secret goes into a **key derivation function** (HKDF, in WireGuard), which produces the symmetric session keys.

### Authentication: who am I talking to?

Plain Diffie–Hellman tells you that you share a secret with *someone*, not *who*. An attacker in the middle could run one exchange with you and another with the server, and relay between them. The defences:

- **TLS, OpenVPN, IPsec**: certificates signed by a certificate authority (CA), or pre-shared secrets.
- **WireGuard**: you *already know* the peer's static public key, because it's written in your config. The handshake mixes in both sides' static keys, so only the holder of the matching private key can complete it. No CA and no passwords.

### Forward secrecy

Each handshake also uses **ephemeral** (throw-away) key pairs, and the session keys depend on them. So if someone records your traffic today and steals your server's private key next year, they still can't decrypt the recording. WireGuard handshakes again about every 2 minutes, so each session key protects only a small window of traffic.

### Why this makes public Wi-Fi safer

On café or hotel Wi-Fi, the network's operator (or an attacker running a fake hotspot) can see and alter everything you send in plaintext, and can lie in DNS answers. With a full-tunnel VPN, they see only UDP packets to one IP address. They can't read them, can't modify them without detection, and can't impersonate your server because they don't have its private key.

What they **can** still do: block or slow down the UDP traffic (a denial of service), and see when you send and how much.

---

## 1.4 How WireGuard works

### The building blocks

| Term | Meaning |
|---|---|
| **Interface** | `wg0` on the server, `utunN` on your Mac. It has a private key, a listen port and one or more tunnel addresses. |
| **Peer** | Another WireGuard node, identified **only** by its public key. As far as the protocol is concerned, server and client are equal: the "server" is simply the peer with a fixed public IP that others connect to. |
| **Endpoint** | The peer's real `IP:port` on the internet. The client is told the server's endpoint. The server *learns* each client's endpoint from the source address of the last authenticated packet. |
| **AllowedIPs** | The tunnel-side IP ranges that belong to a peer. Drives cryptokey routing (below). |
| **PersistentKeepalive** | Optional. Sends an empty authenticated packet every N seconds so NAT boxes keep the UDP mapping open. |
| **PresharedKey** | Optional extra 32-byte symmetric key per peer, mixed into the handshake. It's defence in depth against a future quantum computer breaking Curve25519. |

### Cryptokey routing: AllowedIPs does two jobs

In this course the server has a single peer, your Mac:

```
Server wg0 peer table
┌──────────────────────────────┬──────────────────┐
│ Peer public key              │ AllowedIPs       │
├──────────────────────────────┼──────────────────┤
│ Mac  (<MAC_PUBLIC_KEY>)      │ 10.8.0.2/32      │
└──────────────────────────────┴──────────────────┘
```

1. **Outgoing, like a routing table.** A packet leaving `wg0` for `10.8.0.2` is encrypted *for the Mac's key* and sent to the Mac's current endpoint. If no peer's AllowedIPs contains the destination (say, `10.8.0.5`), the packet is dropped, and Linux reports the error `Required key not available`.
2. **Incoming, like an access-control list.** After decrypting a packet with the Mac's key, WireGuard checks the *inner source IP*. If it isn't inside the Mac's AllowedIPs (`10.8.0.2/32`), the packet is dropped.

The second job has a useful consequence: on the server, a packet that arrives on `wg0` with source `10.8.0.2` **must** have come from the holder of the Mac's private key. Nobody can spoof that address from inside the tunnel. That's why, in Part 5, a firewall rule that allows SSH only through the tunnel is a real access control.

On the **client**, the server peer usually has `AllowedIPs = 0.0.0.0/0, ::/0`: "send everything to the server, and accept packets with any source address coming back from it".

> **AllowedIPs isn't a route.** AllowedIPs decides which *peer* gets a packet that has already been routed to the WireGuard interface. It doesn't add operating-system routes by itself. The helpers do that for you: `wg-quick` on the server and the WireGuard app on your Mac read AllowedIPs and *also* install matching routes. Part 4 shows the routes the Mac app adds.

### The handshake (Noise IK)

WireGuard's handshake is built on the **Noise protocol framework** (pattern `Noise_IKpsk2`). It takes one round trip:

```mermaid
sequenceDiagram
    participant C as Mac (initiator)
    participant S as VPS (responder)
    Note over C: Has a packet to send, no fresh session
    C->>S: Handshake Initiation (148 bytes) <br/> ephemeral public key, encrypted static public key, <br/> encrypted timestamp, MAC1, MAC2
    Note over S: Decrypts the static key: is it a known peer? <br/> Is the timestamp newer than the last one (anti-replay)?
    S->>C: Handshake Response (92 bytes) <br/> ephemeral public key, empty encrypted payload
    Note over C,S: Both derive the same pair of session keys (one per direction)
    C->>S: Transport Data: encrypted inner IP packet
    S->>C: Transport Data
    Note over C,S: New handshake about every 2 minutes while traffic flows
```

Facts worth remembering:

- **Lazy.** A handshake happens only when there's data to send (or a keepalive is due). An idle tunnel sends nothing at all unless `PersistentKeepalive` is set.
- **Rekey.** A session is renewed after about 120 seconds of use, and old keys are rejected after about 180 seconds. That's why `wg show` reports "latest handshake: 1 minute ago" on a healthy, busy tunnel.
- **Silent.** If a packet doesn't come from a known key (its MAC1 field doesn't verify), the server doesn't reply at all. A port scan gets no answer, as if nothing were listening. Under heavy load, the server can answer with a small **cookie** message instead, which makes the sender prove its IP address before the server spends CPU on expensive crypto.
- **Fixed crypto, no negotiation.** Curve25519 (key exchange), ChaCha20-Poly1305 (data), BLAKE2s (hashing), HKDF (key derivation), SipHash (hash tables). There are no cipher suites to misconfigure and no downgrade attacks. If a primitive is ever broken, the protocol version changes.

### UDP only, and why "stateless" is roughly right

WireGuard runs only over **UDP**. Each data packet stands alone: there's no TCP-style connection, no "connected/disconnected" state, and no retransmission at the VPN layer (TCP inside the tunnel takes care of that).

People call it **stateless** because that's how it behaves from the outside. The interface is simply "up". There's no session to set up before it works, and a peer that disappears and comes back isn't "disconnected": it just handshakes again. More precisely, WireGuard keeps very *little* state (the current session keys, a counter, the peer's last endpoint) and manages it with a few timers. Consequences:

- **Roaming is free.** Move from home Wi-Fi to a phone hotspot, and the next packet from your new IP authenticates, so the server updates your endpoint. No reconnect.
- **Fast.** The codebase is small (about 4,000 lines in the original Linux kernel module), it runs inside the kernel on Linux (no copying packets to user space), and its ciphers are fast without special hardware.
- **Easy to spot.** Message types and sizes are fixed (148- and 92-byte handshakes), so deep packet inspection (DPI) recognises WireGuard easily. Part 9 points to tools that disguise VPN traffic.

### Compared with OpenVPN and IPsec

| | WireGuard | OpenVPN | IPsec (IKEv2) |
|---|---|---|---|
| Transport | UDP only | UDP or TCP | UDP 500/4500 for IKE, plus ESP (IP protocol 50, or wrapped in UDP to get through NAT) |
| Crypto | One fixed modern suite | Negotiable (OpenSSL), TLS-based control channel | Negotiable suites |
| Authentication | Static public keys | Certificates, username + password, MFA plugins | Certificates, pre-shared key, EAP |
| Runs in | Kernel on Linux; a Network Extension (user space) on macOS | User space (2.6+ has an optional kernel offload, "DCO") | Kernel |
| Code size | Small | Large (plus OpenSSL) | Large, with complex configs (strongSwan, libreswan) |
| Roaming | Seamless | Reconnects | Needs the MOBIKE extension |
| Built into macOS | No (free app) | No (app) | Yes |
| On networks that block VPNs | Easy to detect | TCP on port 443 blends in better, but is still detectable | Easy to detect and block |

---

## 1.5 Full tunnel, split tunnel, leaks and kill switches

### Full vs split tunnel

```
FULL TUNNEL  (AllowedIPs = 0.0.0.0/0, ::/0)          SPLIT TUNNEL  (AllowedIPs = 10.8.0.0/24, ...)
┌───────┐  everything  ┌────────┐                    ┌───────┐  only listed  ┌────────┐
│  Mac  │══════════════│  VPS   │──► internet        │  Mac  │═══ ranges ════│  VPS   │
└───────┘              └────────┘                    └───┬───┘               └────────┘
                                                         └──── everything else ──► ISP directly
```

- **Full tunnel**: hides your traffic from the local network and ISP, and all your traffic appears to come from the server. The cost: extra latency on everything.
- **Split tunnel**: only chosen destinations use the VPN, for example just your server's private services. WireGuard splits **by IP range only**, not by app or domain name.

This course builds a full tunnel.

### DNS leaks

A DNS leak is when your traffic goes through the tunnel but your **DNS queries don't**, so your ISP's resolver still sees every name you look up. Common causes:

- The client config has no `DNS =` line, so macOS keeps using the Wi-Fi's resolver. In a split tunnel, that resolver is then reached outside the tunnel.
- The DNS server in the config is outside AllowedIPs (only possible in a split tunnel).
- A browser uses its own resolver. For example, a browser's "secure DNS" setting sends queries to the provider you picked there. They're encrypted, so the ISP doesn't see them, but they bypass the DNS server you chose for the tunnel.

The fix: a full tunnel plus a `DNS =` line. Part 4 shows how to verify it.

### IPv6 leaks

Suppose your Wi-Fi gives you IPv6 but the tunnel carries only IPv4. Then any site reachable over IPv6 (Google, Facebook, Cloudflare and many more) is contacted **directly**, outside the VPN.

The fix is to send `::/0` into the tunnel as well. If the server has no IPv6 (the reference server doesn't), it drops those packets, and apps fall back to IPv4 through the tunnel. Part 3's client config uses `AllowedIPs = 0.0.0.0/0, ::/0` for this reason, and Part 4 checks it.

### Kill switch

A kill switch blocks all traffic when the tunnel is down, so nothing silently goes out unprotected.

- **WireGuard itself:** with `0.0.0.0/0`, all traffic is routed into the tunnel. If the server is unreachable, packets go nowhere, so the tunnel already "fails closed" *while it's switched on*. The risk is the time when it's switched off.
- **The macOS app:** some versions of the WireGuard app have offered a checkbox in the tunnel editor along the lines of "Block untunneled traffic (kill-switch)". The version tested here (1.0.16) has no such label in its interface text, and no kill switch was tested on the reference setup. Check what your app version offers.

---

## 1.6 What a self-hosted VPN does and doesn't protect you from

| Threat or goal | Self-hosted WireGuard on a VPS | Notes |
|---|---|---|
| Café, hotel or airport Wi-Fi snooping or tampering | ✅ Protected | The main everyday benefit. |
| Your ISP seeing which sites you visit (DNS, SNI, IPs) | ✅ Hidden from the ISP | The ISP sees encrypted UDP to one datacenter IP, with its volume and timing, and can tell it's WireGuard. |
| Your ISP slowing down specific services | ✅ Usually avoided | Unless it slows down all VPN or UDP traffic. |
| Sites seeing your home IP and location | ✅ They see the server's IP and location | Geolocation databases may take a while to place a new IP correctly. |
| **Anonymity** | ❌ No | The server is rented in **your name**, paid with **your card**. Your VPS provider can see your traffic's metadata (and the content of anything unencrypted). You've moved trust from your ISP to your provider and yourself. |
| Blending in with other users | ❌ No | A commercial VPN's IP is shared by many users. Yours is **dedicated**, so every site you visit sees the same unique IP: it works as a tracking identifier. |
| Tracking by cookies, logins or browser fingerprinting | ❌ No | A VPN changes your IP address and nothing else. |
| Malware, phishing | ❌ No | |
| Streaming catalogues | ⚠️ Often blocked | Datacenter IP ranges are widely flagged. Expect more CAPTCHAs, and some banking or government sites may reject foreign or datacenter IPs. Switch the VPN off for those. |
| Networks that block VPNs | ⚠️ Partly | WireGuard is easy to recognise. See Part 9. |
| Laws and policies | ⚠️ Your responsibility | Rules about VPNs differ by country, and employers and providers have their own policies. Check what applies to you. |

---

## 1.7 The 60-second interview answer

> "A VPN creates a virtual network interface on the client. The OS routes traffic into it, and the VPN software encrypts each IP packet and wraps it in a new UDP packet addressed to the VPN server. The server decrypts it, NATs it to its own public IP and forwards it. Replies come back the same way. Anyone between client and server sees only encrypted UDP to one IP.
>
> WireGuard identifies peers by Curve25519 public keys. A one-round-trip Noise handshake derives per-direction ChaCha20-Poly1305 session keys with forward secrecy, renewed every two minutes. Routing and access control are unified in *cryptokey routing*: each peer has AllowedIPs, which selects the peer for outgoing packets and filters the source address of incoming ones. It's UDP-only, silent to unauthenticated packets, roams seamlessly, and runs in the Linux kernel, so it's fast and has a small attack surface. The trade-offs: no built-in user management or obfuscation, and it's easy to fingerprint."

---

## Checkpoint

You can now:

- Trace a packet from your Mac through NAT, CGNAT and DNS, and list what your ISP sees.
- Explain encapsulation, the virtual interface, and the 60-byte overhead and its effect on MTU.
- Explain symmetric and asymmetric crypto, Diffie–Hellman, authentication and forward secrecy.
- Explain WireGuard peers, both jobs of AllowedIPs, the handshake, and why it's called stateless.
- Explain DNS leaks, IPv6 leaks, kill switches, and the limits of a self-hosted VPN.

To prove it, run this and explain each line of the output:

```bash
route -n get 1.1.1.1
```

**[mac]** Today it shows your router as the `gateway` and your Wi-Fi as the `interface`. You should be able to predict what changes once the tunnel is up (Part 4 checks your prediction).

### Self-test (answers in [answers.md](answers.md#part-1))

1. With HTTPS but no VPN, name three things your ISP can still learn about your browsing.
2. Your tunnel MTU is 1420. Why not 1500?
3. On the server, a packet decrypted with the Mac's key has the inner source address `10.8.0.50` instead of `10.8.0.2`. What happens to it, which mechanism causes that, and why does that matter for firewall rules on `wg0`?
4. Why can't an attacker on hotel Wi-Fi impersonate your WireGuard server, even though they control the network?
5. Your VPN is on and `curl -4 ifconfig.me` shows the server's IP, but a test site shows your home ISP's IPv6 address. What's happening, and what config change fixes it?

[Course home](../README.md) · [Next: Part 2, server setup →](02-server-setup.md)
