# Build your own WireGuard VPN, from first principles

A hands-on guide: rent a small Linux server, set up WireGuard on it by hand, use it from your Mac, then harden it, back it up, monitor it and add ad blocking. Each step explains *why* it's there, so you finish with a working VPN and an understanding of how it works.

**Written for:** software engineers and other technical people who are comfortable in a terminal (SSH, editing files, basic Linux) but aren't networking specialists. Linux basics are skipped. Networking concepts (NAT, routing, DNS, MTU, firewalls, the WireGuard handshake) are explained properly.

---

## What you'll build

- **A WireGuard server on your own VPS**, configured by hand: no install scripts, no web UI. Every line of the config is explained.
- **A full tunnel for your Mac**: all IPv4 traffic and DNS go through the server, and the guide shows how to check there are no DNS or IPv6 leaks.
- **A minimal attack surface**: the only port open to the internet is WireGuard's UDP port. SSH accepts keys only and is reachable only through the tunnel.
- **Hardening**: fail2ban, automatic security updates, and a forwarding rule that stops tunnel traffic from reaching private networks at your provider.
- **Operations**: encrypted backups (with `age`) plus a restore drill, an alert by email when the VPN goes down or traffic nears your plan's allowance, and a monthly maintenance routine.
- **Ad and tracker blocking** with AdGuard Home, running on the server and reachable only through the tunnel, with DNS over HTTPS to its upstream resolvers.
- **Optional: a control panel on your Mac**: one local page that shows the tunnel, the server's health, traffic, updates, backups, AdGuard Home and alerts, and runs the maintenance jobs. It talks to the server only through SSH in the tunnel, so nothing new listens on the server.

A self-hosted VPN shifts trust from your local network and ISP to your VPS provider. It hides your traffic from the café Wi-Fi, but it doesn't make you anonymous. [Part 1.6](docs/01-how-vpns-work.md#16-what-a-self-hosted-vpn-does-and-doesnt-protect-you-from) covers exactly what it does and doesn't protect you from.

## Architecture

```
┌──────────────────── Your Mac ────────────────────┐
│  apps ──▶ WireGuard app (utun interface)         │
│           tunnel address 10.8.0.2                │
└────────────────────────┬─────────────────────────┘
                         │  encrypted UDP to <SERVER_PUBLIC_IP>:51820
                         │  (your Wi-Fi and ISP see only this)
                         ▼
┌────────────── Your VPS, Ubuntu 24.04 ────────────┐
│  <WAN_IF>  <SERVER_PUBLIC_IP>                    │
│    firewall: only UDP 51820 open to the world    │
│        │                                         │
│        ▼                                         │
│  wg0  10.8.0.1                                   │
│    ├── SSH :22            tunnel only (Part 5)   │
│    ├── AdGuard Home :53   tunnel only (Part 8)   │
│    └── forward + NAT (MASQUERADE) ──┐            │
└─────────────────────────────────────┼────────────┘
                                      ▼
                  websites see <SERVER_PUBLIC_IP>
```

Your Mac encrypts each packet and sends it to the server inside a UDP datagram. The server decrypts it, rewrites the source address to its own public IP (NAT) and forwards it to the internet. Replies take the same path back. [Part 1](docs/01-how-vpns-work.md) builds this picture up from a single packet.

## Prerequisites

- **A Mac** where you can install apps and use Terminal. The client is the official WireGuard app from the Mac App Store.
- **[Homebrew](https://brew.sh)** on the Mac, for `age` (encrypted backups, Part 6) and, optionally, `iperf3` (speed test, Part 4).
- **A VPS running Ubuntu 24.04 with a public IPv4 address.** Any provider works if it lets you:
  - log in as root (or a sudo user) with an SSH key,
  - receive UDP traffic on a port you choose,
  - load kernel modules: a KVM-based VPS can, but some container-based plans (OpenVZ, LXC) can't run WireGuard in the kernel; check the plan's virtualization type if it's not stated,
  - get back in when SSH doesn't work, through a web console or a **rescue mode**. You'll rely on this if you ever lock yourself out.

  1 vCPU and 1 GB of RAM is plenty: AdGuard Home used about 60–80 MB of RAM on the reference setup.
- **A password manager** (or another safe place) for the backup encryption key.
- **Optional:** a free [Healthchecks.io](https://healthchecks.io) account for the email alerts in Part 6.

## Cost

| Item | Cost |
|---|---|
| VPS | A few dollars a month for a small plan. The reference setup is a Cherry Servers "Cloud VPS 1 (Gen 2)" in Singapore at about **$3.21/month** (December 2026). Prices and plan names change: check your provider's plan page. |
| Traffic | Usually included up to a monthly allowance (the reference plan lists 1 TB). Part 6 warns you at 80 %. |
| WireGuard, AdGuard Home, fail2ban, vnStat, age | Free and open source |
| WireGuard app for macOS | Free |
| Healthchecks.io | The free tier is enough (optional) |

Cherry Servers is named only because that's what this guide was tested on. It isn't a requirement or a recommendation, and nothing here is an affiliate link.

## Tested on

| Component | Version / detail |
|---|---|
| VPS | Cherry Servers Cloud VPS 1 (Gen 2), Singapore: 1 vCore, 1 GB RAM, KVM |
| Server OS | Ubuntu 24.04.5 LTS, x86_64, kernel 6.8 |
| WireGuard | Kernel module (built into Ubuntu's kernel), `wireguard-tools` v1.0.20210914 |
| Firewall | `iptables` 1.8.10 with `iptables-persistent` |
| Other server packages | fail2ban 1.0.2, vnStat 2.12, unattended-upgrades 2.9.1 |
| AdGuard Home | v1.0.3 |
| Client | macOS 27.2 on Apple Silicon, WireGuard app 1.0.16 |
| Backups | `age` 1.4.0 on the Mac |
| Control panel (Part 9) | Python 3.15 from Homebrew on the Mac (3.11 or newer needed); the agent uses the server's Python 3.12 |
| Network path | From Dhaka, Bangladesh, to the Singapore VPS (about 90 ms round trip through the tunnel) |
| Tested | December 2026 |

Measured numbers in the parts (latency, throughput, MTU) come from this setup. They're labelled as examples: yours will differ.

## Table of contents

| Part | What you'll do | Time |
|---|---|---|
| 1. [How VPNs work](docs/01-how-vpns-work.md) | Packets, NAT, DNS, tunnelling, the crypto WireGuard uses, the handshake, leaks, and what a VPN doesn't protect | 1–2 h reading |
| 2. [Server setup](docs/02-server-setup.md) | Rent a VPS, create an SSH key, first login, OS firewall, WireGuard configured by hand | 1–1.5 h |
| 3. [Mac client](docs/03-mac-client.md) | The client config line by line, import it into the WireGuard app, clean up key copies, a status command | 15–20 min |
| 4. [Verify](docs/04-verify.md) | Public IP, routing, DNS and IPv6 leak tests, MTU, handshake, speed and latency | 30–45 min |
| 5. [Hardening](docs/05-hardening.md) | SSH keys only and only through the tunnel, fail2ban, automatic updates, least-privilege forwarding, key storage and rotation | About 1 h |
| 6. [Operations](docs/06-operations.md) | Encrypted backups and a restore drill, monitoring and alerts, a maintenance routine, recovery | 1–1.5 h |
| 7. [Troubleshooting](docs/07-troubleshooting.md) | Symptom → cause → fix table, diagnostic toolkit, two safe simulated failures, MTU and blocked ports | Reference (30 min for the simulations) |
| 8. [AdGuard Home](docs/08-adguard-home.md) | Ad and tracker blocking for the tunnel, bound to the tunnel address, DNS over HTTPS upstream | About 1 h |
| 9. [Control panel](docs/09-admin-panel.md) (optional) | A local web panel on your Mac for the whole VPN: live status, the monthly checks, AdGuard Home, alerts, and one-click backup, upgrade and reboot jobs | 20–30 min |

The times are rough. Altogether, plan on 5–7 hours of hands-on work plus the reading.

Each part starts with **what you'll do, how long it takes and what you need**, and the hands-on parts end with a **Checkpoint**: what works now, and a command that proves it.

### Suggested path

1. Read Part 1 first. The later parts assume its vocabulary.
2. Do Parts 2–4 in one sitting, and stop when the Part 4 checklist passes. You then have a working VPN.
3. Do Part 5 on another day, with fresh eyes: it changes how you reach the server over SSH.
4. Do Part 6 right after Part 5, so your hardened server is backed up and monitored.
5. Keep Part 7 open whenever something breaks. Part 8 is optional but worth it.
6. Part 9 is optional too: add the panel once Part 6 works, as a faster way to run its routine.

## Repository layout

```
wireguard-vpn/
├── README.md          this file
├── docs/              the guide: Parts 1–9 (images/: the panel screenshot)
├── server/            the example configs and scripts the parts use
│   ├── wg0.conf.example                 annotated server config
│   ├── client-full-tunnel.conf.example  annotated Mac client config
│   ├── wg-status.sh                     (server) per-peer status with names
│   ├── backup.sh                        (Mac) age-encrypted config backup over SSH
│   ├── monthly-check.sh                 (Mac) read-only monthly health report
│   └── monitoring/                      (server) Healthchecks and traffic-check scripts, systemd units, settings template
├── panel/             the optional control panel (Part 9): run.sh, the app, its tests, the server-side agent
└── LICENSE
```

Get a copy on your Mac:

```bash
git clone https://github.com/kaikobud/wireguard-vpn.git
```

**[mac]** Downloads the guide and its scripts. The parts tell you when to copy a script to the server.

## Conventions

- **Every command is in its own code block**, followed by a one-line explanation. A tag says where to run it: **[mac]** (Terminal on your Mac) or **[server]** (an SSH session on the VPS).
- **Server commands use `sudo`.** That also works when you're logged in as root, which many providers give you by default. Part 2 explains this once.
- **Two SSH aliases**, defined in Part 2:
  - `vpn`: the server's tunnel address, `10.8.0.1`. This is the normal way in once the tunnel is up.
  - `vpn-public`: the server's public IP. You use it only until Part 5 closes public SSH, and again if you ever rebuild on a new server (Part 6.4).
- **Addressing:** tunnel network `10.8.0.0/24`, server `10.8.0.1`, Mac `10.8.0.2`. These are examples, not secrets: you can use them as they are.
- **Labels:** a few sections are kept for reference even though they weren't run on the reference setup. They're marked **"not tested on the reference setup"**. Provider-specific details are hedged ("on Cherry Servers, ...", "check your provider's docs").
- **Diagrams** are ASCII or Mermaid. Both render on GitHub.

### Placeholders

Placeholders look like `<THIS>`. Replace them with your own value, including the angle brackets. This repository contains no real keys or IP addresses.

| Placeholder | Meaning |
|---|---|
| `<SERVER_PUBLIC_IP>` | Your VPS's public IPv4 address, from your provider's portal |
| `<WAN_IF>` | The server's internet-facing network interface, e.g. `eth0` or `ens3`. Part 2 shows how to find it. |
| `<SERVER_PRIVATE_KEY>` / `<SERVER_PUBLIC_KEY>` | The server's WireGuard key pair, created in Part 2 |
| `<MAC_PRIVATE_KEY>` / `<MAC_PUBLIC_KEY>` | Your Mac's WireGuard key pair, created in Part 2 |
| `<MAC_PRESHARED_KEY>` | The optional extra symmetric key shared by the server and your Mac (Part 2) |
| `<HEALTHCHECKS_UUID_UP>` / `<HEALTHCHECKS_UUID_TRAFFIC>` | The IDs in your two Healthchecks.io ping URLs (Part 6) |
| `<BACKUP_FILE>` | The name of one of your encrypted backup files (Part 6) |

A placeholder that is used in only one step is explained in that step.

### Things that may have changed

This guide was tested in December 2026. These are the areas most likely to drift:

| Area | What may differ | What to do |
|---|---|---|
| Your provider's portal | Menu names, plan names, prices, where the console or rescue mode is | Search the provider's docs for "rescue mode", "console", "firewall" |
| Ubuntu 24.04 | Package versions; details of SSH socket activation | `apt policy <package>`, `systemctl status ssh.socket` |
| WireGuard app for macOS | Button and menu labels | Check the publisher is the WireGuard Development Team |
| AdGuard Home | Setup wizard screens, config file keys | Its official docs and release notes for your version |
| Healthchecks.io | Free-tier limits; where API keys are created | Its pricing page and API docs |
| AdGuard Home's HTTP API (Part 9) | Endpoints or login behaviour in newer releases | `./panel/run.sh --test` after updating either; the `openapi/` folder in AdGuard Home's GitHub repository |
| macOS tools used by the panel | Output of `networkQuality`, `scutil` | The panel's parsers have tests with real captures: rerun `--test` and compare with the tool's output |

If your screen doesn't match a step, look at what the step is *for* (each section explains it) and find the equivalent.

## Disclaimer

- **Laws and terms differ.** Rules about running and using VPNs differ by country, and providers have their own terms of service. Check what applies to you: you're responsible for following those rules.
- **No warranty.** You run these commands on your own server at your own risk. The guide arms a rollback before every risky change and explains how to get back in if you lock yourself out, but read each step before running it.
- **Not an anonymity tool.** A VPS is rented in your name and its IP points back to that account. See [Part 1.6](docs/01-how-vpns-work.md#16-what-a-self-hosted-vpn-does-and-doesnt-protect-you-from).

## About the author

Written by Kaikobud Sarkar ([LinkedIn](https://www.linkedin.com/in/kaikobud)). Corrections and suggestions are welcome as issues or pull requests.

## License

Documentation (this README and `docs/`): [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Scripts and examples (`server/`): MIT. See [LICENSE](LICENSE).

---

Start here: **[Part 1: How VPNs work →](docs/01-how-vpns-work.md)**
