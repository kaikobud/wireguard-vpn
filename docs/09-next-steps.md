# Part 9: Next steps

[← Part 8](08-adguard-home.md) · [Course home](../README.md) · [Self-test answers →](answers.md)

**What you'll do:** get a short overview of two directions to go from here: protocols that get through networks that block WireGuard, and mesh VPNs with a central control plane. Each one gets a paragraph or two on what it is, how it relates to the server you built, and where its official docs are.

**Time:** about 10 minutes of reading.

**You need:** nothing new. It helps to have finished Parts 1–6.

> **Pointers only, not tested on the reference setup.** None of these tools were installed while this course was tested. They move fast: names, parameters and recommended apps change. When you set one up, **follow its official docs**, not this summary.

One thing left out on purpose: install scripts and web UIs that set up WireGuard for you (such as a one-file install script, or wg-easy in Docker). They automate what Part 2 did by hand. Now that you know what each line does, you can read what they configure and decide whether you trust it.

## Contents

- [9.1 Obfuscated protocols for networks that block VPNs](#91-obfuscated-protocols-for-networks-that-block-vpns)
- [9.2 Tailscale, Headscale, NetBird: the mesh approach](#92-tailscale-headscale-netbird-the-mesh-approach)
- [Checkpoint](#checkpoint)

---

## 9.1 Obfuscated protocols for networks that block VPNs

WireGuard is easy to recognize on the wire: its messages have fixed types and sizes, and the handshake always looks the same ([Part 1](01-how-vpns-work.md)). A network that uses **deep packet inspection** (DPI), as some corporate networks and some countries do, can block it on any port. Moving it to UDP 443 ([7.6](07-troubleshooting.md#76-networks-that-block-wireguards-port)) only gets past simple port filters.

Two families of tools change what the traffic looks like. Rules about circumvention tools differ by country and by employer: check what applies to you first (see the [disclaimer](../README.md#disclaimer)).

### AmneziaWG

**What:** a fork of WireGuard that keeps its cryptography and performance, but changes how its packets look: random "junk" packets before the handshake, random padding on handshake messages, and configurable message-type headers, so the traffic no longer matches WireGuard's signature. With every obfuscation parameter set to zero, it behaves like plain WireGuard.

**How it fits:** the smallest step from your setup. The config format is the `wg0.conf` you know, plus extra `[Interface]` parameters (named like `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`–`H4`; newer versions add more) that must match on the server and the client. On the Mac, the AmneziaVPN or AmneziaWG apps are the clients. It can run next to your normal WireGuard, on another UDP port, so you can keep both. It's still UDP, so it doesn't help where all UDP is blocked.

**Docs:** <https://docs.amnezia.org/> · Code: <https://github.com/amnezia-vpn/amneziawg-go> (userspace version); the kernel module is in the same GitHub organization.

### Xray (VLESS + REALITY, and similar)

**What:** a proxy platform (the successor to V2Ray) whose transports make traffic look like ordinary HTTPS. In **REALITY** mode, the TLS handshake looks like a connection to a real, popular website: a censor that probes your server sees that site's real certificate. It runs over **TCP 443**, so it works where UDP is blocked entirely.

**How it fits:** a different world from WireGuard. It's a proxy, not a layer-3 VPN: client apps capture all traffic with a TUN mode. It has many settings and a fast-moving ecosystem of clients and third-party web panels. Carrying TCP connections inside a TCP tunnel is also less efficient than WireGuard's UDP: a lost packet stalls everything behind it. Use it only when you need it, and check the Xray docs for the currently recommended macOS client.

**Docs:** <https://xtls.github.io/> · Code: <https://github.com/XTLS/Xray-core>

### Which one to try

| What the network blocks | Try first |
|---|---|
| UDP port 51820 only | WireGuard on UDP 443 ([7.6](07-troubleshooting.md#76-networks-that-block-wireguards-port)) |
| WireGuard on every port (DPI), but other UDP works | AmneziaWG |
| All UDP, or everything that doesn't look like HTTPS | Xray with VLESS + REALITY over TCP 443 |

---

## 9.2 Tailscale, Headscale, NetBird: the mesh approach

Your setup is **hub and spoke**: every device talks to one server, keys are managed by hand, and anyone with a config file is in. Companies need more: users from single sign-on (Google Workspace, Microsoft Entra ID, Okta), devices that reach **each other** directly (a mesh), access rules ("only the DevOps group can SSH to production"), automatic key distribution and rotation, and audit logs. These products add that **on top of WireGuard**: a control plane hands out keys and policy, and WireGuard still carries the data.

```
        Control plane: coordination server, SSO, access rules, key distribution
            ▲                 ▲                  ▲
            │ (metadata only) │                  │
       ┌────┴─────┐      ┌────┴─────┐      ┌─────┴──────┐
       │ Laptop A │◄════►│ Laptop B │◄════►│ VPN server │   ◄═ WireGuard data, device to device
       └──────────┘      └──────────┘      │ (exit node)│      (NAT traversal, relays as fallback)
                                           └────────────┘
```

| | Tailscale | Headscale | NetBird |
|---|---|---|---|
| What it is | A commercial service: WireGuard mesh with a hosted control plane | An open-source, self-hosted implementation of Tailscale's control server | An open-source WireGuard mesh platform: self-host it or use their cloud |
| Clients | The official Tailscale apps | The official Tailscale apps, pointed at your server | The NetBird apps |
| Identity | Hosted sign-in with common identity providers, or OIDC | OIDC, with your own identity provider | OIDC identity providers |
| Access rules | A policy file with groups and tags | A policy file (a subset of Tailscale's) | Groups and policies in its dashboard |
| Your VPS's role | **Exit node** (all internet traffic leaves through it) or subnet router | The same | Exit node or routing peer |
| Docs | <https://tailscale.com/kb> | <https://headscale.net/> | <https://docs.netbird.io/> |

**The easiest experiment:** install Tailscale on your VPS and your Mac, and advertise the VPS as an exit node (check Tailscale's docs for the current command and the approval step in its admin console). You get the same result as your setup, your traffic leaving from the VPS's IP, without any open inbound port: Tailscale reaches the server through NAT traversal and relays. With only one Mac, that's all it repeats. The mesh starts to pay off with several devices or several people. The trade-off: you depend on a third party's control plane, unless you run Headscale or NetBird yourself, and then you operate, update and back up that control plane too. Free personal plans exist; their limits change, so check current pricing.

**Interview angle:** "How would you give 200 engineers VPN access?" A strong answer explains what a control plane adds to bare WireGuard: identity instead of anonymous key files, automatic key distribution and rotation, coordination for NAT traversal, central access policy, and audit logs. Then it explains why the data plane can stay plain WireGuard.

---

## Checkpoint

You've finished the course. You built a WireGuard server by hand, connected your Mac to it, verified there are no leaks, hardened it, backed it up, monitored it, practised failures and added your own DNS resolver. You also know which tools to reach for when a network blocks WireGuard, and what a mesh control plane would add.

Prove the whole setup is healthy:

```bash
./server/monthly-check.sh vpn
```

**[mac, tunnel on, from the repository folder]** Runs the read-only health report from [6.3](06-operations.md#monthly-about-15-minutes). It should end with `== 0 warning(s)`. Keep running it monthly: that, the routine in 6.3 and a fresh backup after every change are what keep this VPN working for years.

### Self-test (answers in [answers.md](answers.md#part-9))

1. A network blocks your WireGuard on every port, but other UDP traffic works. Which tool would you try first, and why not Xray?
2. You moved WireGuard to UDP 443. It works on one network but not on another that uses deep packet inspection. Why?
3. What does a Tailscale-style control plane add on top of plain WireGuard?
4. What do you gain by running Headscale instead of using Tailscale's hosted control plane, and what do you take on?

[← Part 8](08-adguard-home.md) · [Course home](../README.md) · [Self-test answers →](answers.md)
