# Part 2: Server setup

[← Part 1](01-how-vpns-work.md) · [Course home](../README.md) · [Next: Part 3, Mac client →](03-mac-client.md)

**What you'll do:** rent a small Ubuntu 24.04 VPS, log in with an SSH key, write a firewall that opens exactly one UDP port to the internet (plus SSH, until Part 5), and configure WireGuard by hand. At the end the server is running with your Mac as its first peer, and the Mac's config file is ready to import in Part 3.

**Time:** 1–1.5 hours, most of it reading what each line does.

**You need:** your Mac with Terminal, a payment method your VPS provider accepts, and the vocabulary from [Part 1](01-how-vpns-work.md) (NAT, AllowedIPs, MTU).

## Contents

- [2.1 Choose a VPS](#21-choose-a-vps)
- [2.2 Create an SSH key on your Mac](#22-create-an-ssh-key-on-your-mac)
- [2.3 Rent the server](#23-rent-the-server)
- [2.4 First login and updates](#24-first-login-and-updates)
- [2.5 Is there a cloud firewall?](#25-is-there-a-cloud-firewall)
- [2.6 The OS firewall](#26-the-os-firewall)
- [2.7 Install and configure WireGuard by hand](#27-install-and-configure-wireguard-by-hand)
- [Checkpoint](#checkpoint)

---

## 2.1 Choose a VPS

WireGuard needs very little: one vCPU and 512 MB–1 GB of RAM serve a handful of devices easily. What matters more is the network and what the provider lets you do.

| Requirement | Why it matters | How to check |
|---|---|---|
| **Ubuntu 24.04** image | The commands in this course were tested on it. Other distributions work, but package names and defaults differ. | The OS list when ordering |
| **A public IPv4 address** | Your Mac needs a fixed address to send its UDP packets to. IPv6 isn't needed. | Plan description; usually included |
| **KVM virtualization** (or another full VM) | WireGuard runs in the Linux kernel. Container-based plans (OpenVZ, LXC) share the host's kernel and often can't load the module. | Plan page; after login, `systemd-detect-virt` |
| **Inbound UDP allowed** | WireGuard is UDP-only. A few providers filter or rate-limit UDP. | Terms of service, support docs |
| **A web console or rescue mode** | Your way back in if a firewall or SSH change locks you out. You will be glad of it once. | Search the provider's docs for "rescue mode" or "console" |
| **A traffic allowance you won't hit** | All your browsing passes through the server, in and out. | Plan page (Part 6 sets up an alert at 80 %) |
| **VPN use allowed** | Some providers restrict it in their terms. | Terms of service |

**Location.** Pick the region closest to you *in network terms*: lower round-trip time matters more for everyday browsing than raw bandwidth. Many providers publish a test IP or "looking glass" per region: `ping` it from your Mac and compare. Your traffic will appear to come from that country, which affects which content and prices websites show you.

**Tested on:** a Cherry Servers "Cloud VPS 1 (Gen 2)" in Singapore (1 vCore, 1 GB RAM, KVM, public IPv4, 1 TB of traffic listed), about $3.21/month in December 2026. That's simply what this course was tested on, not a recommendation. Plan names and prices change, so check your provider's plan page.

---

## 2.2 Create an SSH key on your Mac

You'll log in with a key, never a password. A dedicated key for this server means you can revoke it without touching your other access.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/vpn_ed25519 -C "wireguard-vpn"
```

**[mac]** Creates an Ed25519 key pair: `~/.ssh/vpn_ed25519` (private, stays on your Mac) and `~/.ssh/vpn_ed25519.pub` (public, goes to the server). The `-C` text is just a label.

`ssh-keygen` asks for a **passphrase**. With one, a stolen copy of the key file is useless without it. Without one, the key relies on your Mac's disk encryption (FileVault) and login password. Either choice works for this course. [Part 5.6](05-hardening.md#56-keys-safe-storage-and-rotation) discusses the trade-off. If you set a passphrase, macOS can remember it in the Keychain (see the SSH config in 2.4).

```bash
pbcopy < ~/.ssh/vpn_ed25519.pub
```

**[mac]** Copies the **public** key to the clipboard, ready to paste into the provider's portal. Never paste or upload the file without `.pub`.

---

## 2.3 Rent the server

The order form differs per provider, but the decisions are the same:

1. **Image:** Ubuntu 24.04 LTS (64-bit). Not a "minimal" or "with Docker" variant.
2. **Region:** the one you picked in 2.1.
3. **Plan:** the smallest that meets 2.1. You can usually resize later.
4. **SSH key:** paste the public key from 2.2. Most providers install it for `root` (some for a default user such as `ubuntu`). On the reference setup, the key added at order time was installed for `root`.
5. **Extras:** you don't need backups, a managed firewall, monitoring add-ons or extra IPs. The course covers those itself.

When the server is running, note its **public IPv4 address** from the portal. That's your `<SERVER_PUBLIC_IP>` from now on.

**Find your way back in, now.** Before you change anything, locate the provider's **web console** or **rescue mode** in the portal, so you know where it is when you need it. A rescue mode boots a temporary system with your server's disk attached, so you can fix a broken SSH or firewall config. On Cherry Servers it's under the server's **Actions → Rescue mode**. On the reference setup it was located but never needed, so [Part 6.4](06-operations.md#rescue-mode) describes using it only in outline, marked as not rehearsed.

**Secure the provider account too.** Whoever controls the portal controls the server, keys or not. [Part 5.7](05-hardening.md#57-your-provider-account) has the short checklist.

---

## 2.4 First login and updates

### Two SSH aliases

You'll reach the server two ways during the course:

| Alias | Connects to | Used |
|---|---|---|
| `vpn-public` | `<SERVER_PUBLIC_IP>`, over the internet | Now, until [Part 5.2](05-hardening.md#52-ssh-only-through-the-tunnel) closes public SSH |
| `vpn` | `10.8.0.1`, the server's tunnel address | From Part 3 on, once the tunnel is up. The normal way in. |

Define both now:

```bash
cat >> ~/.ssh/config <<'EOF'

Host vpn-public
  HostName <SERVER_PUBLIC_IP>
  User root
  IdentityFile ~/.ssh/vpn_ed25519
  IdentitiesOnly yes

Host vpn
  HostName 10.8.0.1
  HostKeyAlias <SERVER_PUBLIC_IP>
  User root
  IdentityFile ~/.ssh/vpn_ed25519
  IdentitiesOnly yes
EOF
```

**[mac]** Appends both aliases to your SSH config. Then open `~/.ssh/config` and replace both `<SERVER_PUBLIC_IP>` placeholders with your server's address.

What the options do:

- `IdentitiesOnly yes` offers only this key, not every key in your agent. That matters once SSH allows only three attempts (Part 5.1).
- `HostKeyAlias <SERVER_PUBLIC_IP>` makes `vpn` check the server's host key under the same `known_hosts` entry as `vpn-public`. Same server, two addresses: without it, SSH would treat `10.8.0.1` as a new, unknown host.
- If your provider gave you a non-root user, change `User root` to that name.
- If you set a key passphrase, add `AddKeysToAgent yes` and `UseKeychain yes` to both blocks, so macOS stores it in the Keychain.

### Log in

```bash
ssh vpn-public
```

**[mac]** Logs in over the internet. The first time, SSH shows the server's host key fingerprint and asks whether to trust it.

That first-connection question is **trust on first use**. If an attacker sat between you and the server right now, you'd be trusting *their* key. Some providers show the server's fingerprints in the web console or boot log: compare them if yours does. Otherwise, accepting on first use from a network you trust is the usual trade-off, and from then on SSH warns loudly if the key ever changes.

### A note on `sudo`

Server commands in this course start with `sudo`. If you're logged in as root, as on the reference setup, `sudo` simply runs the command. If you're a normal user with sudo rights, it's required. One trap: in `sudo cmd > /etc/file`, the redirection runs in *your* shell, not as root, so it fails for a normal user. The course writes root-owned files with `sudo tee` or `sudo sh -c '...'` for that reason.

### Check the basics

```bash
systemd-detect-virt
```

**[server]** Prints the virtualization type. `kvm` (or another full-VM type such as `microsoft` or `vmware`) is what you want. `openvz` or `lxc` means a container, and the kernel module may not be available.

```bash
sudo apt update && sudo apt full-upgrade -y
```

**[server]** Refreshes the package lists and installs all pending updates, including a new kernel if there is one.

```bash
[ -f /var/run/reboot-required ] && sudo reboot
```

**[server]** Reboots only if an update asked for it (typically a new kernel). Wait about a minute, then `ssh vpn-public` again.

### Find the internet-facing interface

The firewall and NAT rules need the name of the interface that faces the internet: `<WAN_IF>`.

```bash
ip -o -4 route show to default
```

**[server]** Shows the default route. The word after `dev` is your `<WAN_IF>`, e.g. `eth0` or `ens3`.

```bash
ip -br addr
```

**[server]** Lists every interface and its addresses in one line each.

You'll see one of two layouts, and the course works with both:

- **The public IP is on `<WAN_IF>` itself** (the reference setup: `eth0` holds `<SERVER_PUBLIC_IP>/32`). The default route then often looks like `default via 192.168.0.1 dev eth0 onlink`: with a `/32` address there's no local subnet the gateway could belong to, so `onlink` tells the kernel "send to this gateway through `eth0` anyway".
- **A private address is on `<WAN_IF>`** (e.g. `10.0.0.57`), and the provider's network translates it 1:1 to your public IP outside the VM. Large clouds work this way. The server never sees its public IP on any interface, and its NAT rule produces the private address, which the provider then maps to the public one.

You may also see a **second interface** with a private address (on the reference setup, `ens4` in a `10.x` range). That's usually the provider's private network between your servers. The rules in this part forward tunnel traffic only to `<WAN_IF>`, and [Part 5.5](05-hardening.md#55-least-privilege-forwarding) blocks private ranges from the tunnel explicitly.

```bash
curl -4 -s https://ifconfig.me; echo
```

**[server]** Prints the public IPv4 address the internet sees for this server. It must match `<SERVER_PUBLIC_IP>` from the portal.

---

## 2.5 Is there a cloud firewall?

There can be **two firewalls** between the internet and WireGuard:

```
Internet ──► [ provider's cloud firewall ] ──► VM's network interface ──► [ OS firewall (iptables) ] ──► WireGuard
              outside the VM, set in the portal                            inside the VM, set by you
              (not every provider has one)
```

Both must allow the traffic. The difference shows up when you debug:

- A packet blocked by a **cloud firewall never reaches the VM**: `tcpdump` on the server shows nothing.
- A packet blocked by the **OS firewall does arrive**: `tcpdump` shows it, and the kernel then rejects it.

That's the single most useful fact for debugging "no handshake" ([Part 7.4](07-troubleshooting.md#74-reading-a-failing-capture)).

Check your provider's portal and docs for anything called "firewall", "security group" or "security list" attached to the server or its network. If there is one:

- Allow **UDP 51820** from anywhere (`0.0.0.0/0`).
- Leave **TCP 22** open for now. Part 5.2 restricts SSH to the tunnel in the OS firewall.
- Prefer **stateful** rules: they let reply traffic back automatically.

Why open UDP 51820 to the whole internet? Your Mac connects from addresses that change (home, café, hotel, phone hotspot), often behind CGNAT. And WireGuard stays silent towards any packet without a valid key ([Part 1.4](01-how-vpns-work.md#14-how-wireguard-works)), so a port scanner learns nothing from the open port.

On the reference setup (Cherry Servers), there was no cloud firewall in front of the VPS as far as could be found, so the OS firewall in 2.6 is the only one.

---

## 2.6 The OS firewall

### The design

| Traffic | Rule | Why |
|---|---|---|
| Replies to connections the server started (apt, DNS, NTP) | Accept `RELATED,ESTABLISHED` | Checked first because it matches most packets. Conntrack remembers each connection, so replies come back in without a rule per service. |
| Loopback (`lo`) | Accept | Local services talk to each other over `127.0.0.1` (e.g. the system DNS resolver). |
| ICMP | Accept | "Fragmentation needed" messages make Path MTU Discovery work, and ping helps you debug. Blocking ICMP causes the hard-to-find "small pages load, large ones hang" problem. |
| TCP 22 (SSH) | Accept from anywhere **for now** | Your way in until Part 5.2 restricts it to the tunnel. |
| UDP 51820 (WireGuard) | Accept from anywhere | The VPN itself. |
| Everything else in | **REJECT** | Default deny. |
| Forwarding (routing between interfaces) | **REJECT** | The server routes nothing unless a rule allows it. WireGuard adds exactly the rules it needs in 2.7. |

Two choices worth understanding:

- **REJECT, not DROP.** DROP silently discards a packet, and the sender waits for a timeout. REJECT answers with an ICMP error at once. Against port scanners DROP buys almost nothing (the open UDP port is silent anyway), and REJECT makes your own debugging much faster: a blocked connection fails immediately with a clear error.
- **Chain policies stay `ACCEPT`, with a final REJECT rule.** The effect is the same deny-by-default. The difference shows if the rules are ever flushed by mistake: with the REJECT *rule*, a flush leaves the server open, and you can still log in to fix it. With a DROP *policy*, a flush locks everyone out, you included.

Two kinds of rules, two homes:

| Rules | Where they live | Why |
|---|---|---|
| INPUT and the final FORWARD REJECT | `/etc/iptables/rules.v4` and `rules.v6`, loaded at boot | They belong to the server, whether or not WireGuard is running. |
| WireGuard's FORWARD accepts and NAT | `PostUp`/`PostDown` in `wg0.conf` (2.7) | They only make sense while `wg0` exists, so they're created and removed with it. |

**One frontend only.** Ubuntu ships `ufw`, a friendlier frontend to the same kernel firewall. Two tools managing one ruleset overwrite each other, so this course uses plain `iptables` files and no `ufw`. (On Ubuntu 24.04, `iptables` is the nftables-backed variant. That's fine, and fail2ban's own nftables table in Part 5.3 lives alongside it without conflict.)

### Look first

```bash
sudo nft list ruleset
```

**[server]** Shows every rule loaded in the kernel, whichever tool created it. On a fresh Ubuntu image this is usually empty. If your provider's image loaded rules, read them before you replace them.

### Install `iptables-persistent`

```bash
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y iptables-persistent
```

**[server]** Installs `netfilter-persistent`, the service that loads `/etc/iptables/rules.v4` and `rules.v6` at boot. `DEBIAN_FRONTEND=noninteractive` skips the "save current rules?" question; you write the files yourself next.

apt **removes `ufw`** as part of this install, because the two packages conflict. That's expected.

```bash
systemctl is-enabled netfilter-persistent
```

**[server]** Should print `enabled`: the rules files will be loaded at every boot.

### Write the rules

```bash
sudo sh -c 'iptables-save > /etc/iptables/rules.v4.orig && ip6tables-save > /etc/iptables/rules.v6.orig'
```

**[server]** Saves the rules running *now* as your way back. This is safe at this point because WireGuard isn't installed yet (see the warning at the end of 2.7 for why it isn't later).

```bash
sudo tee /etc/iptables/rules.v4 > /dev/null <<'EOF'
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -p tcp -m conntrack --ctstate NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -p udp -m udp --dport 51820 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
-A FORWARD -j REJECT --reject-with icmp-host-prohibited
COMMIT
EOF
```

**[server]** Writes the IPv4 rules from the design table. The file is in `iptables-save` format: `*filter` selects the table, `:CHAIN POLICY` lines set the policies, each `-A` appends one rule, and `COMMIT` applies the whole table at once.

```bash
sudo tee /etc/iptables/rules.v6 > /dev/null <<'EOF'
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p ipv6-icmp -j ACCEPT
-A INPUT -p tcp -m conntrack --ctstate NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -p udp -m udp --dport 51820 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp6-adm-prohibited
-A FORWARD -j REJECT --reject-with icmp6-adm-prohibited
COMMIT
EOF
```

**[server]** The same policy for IPv6. Even if your server has no public IPv6 address today, it has link-local IPv6 addresses, and WireGuard listens on IPv6 too. If the provider enables IPv6 later, the firewall is already closed. ICMPv6 must be allowed: IPv6 uses it for neighbour discovery, the equivalent of ARP.

```bash
sudo sh -c 'iptables-restore --test < /etc/iptables/rules.v4 && ip6tables-restore --test < /etc/iptables/rules.v6' && echo "syntax OK"
```

**[server]** Parses both files without loading them. A typo shows up here, not halfway through applying.

### Apply them with a safety net

Here's the habit the rest of the course depends on: **before any firewall change, arm an automatic rollback.** If the new rules lock you out, the rollback restores the old ones a few minutes later, without you.

```bash
sudo systemd-run --unit=fw-revert --on-active=5min sh -c 'cp /etc/iptables/rules.v4.orig /etc/iptables/rules.v4; cp /etc/iptables/rules.v6.orig /etc/iptables/rules.v6; iptables-restore < /etc/iptables/rules.v4; ip6tables-restore < /etc/iptables/rules.v6'
```

**[server]** Creates a one-off systemd timer, `fw-revert`, that puts the saved rules back in five minutes unless you cancel it. It runs inside systemd, not in your SSH session, so it fires even if your session is dead. (If it does fire, write the two files again from above before retrying.)

```bash
sudo sh -c 'iptables-restore < /etc/iptables/rules.v4 && ip6tables-restore < /etc/iptables/rules.v6'
```

**[server]** Loads the new rules into the kernel. Your current SSH session survives because its packets match the `RELATED,ESTABLISHED` rule.

Surviving isn't proof, though: the existing session would survive even if *new* connections were blocked. So open a **new** Terminal window on your Mac:

```bash
ssh vpn-public 'echo new SSH connections work'
```

**[mac]** Opens a fresh SSH connection through the new rules. If it prints the message, SSH is reachable.

```bash
sudo systemctl stop fw-revert.timer
```

**[server]** Cancels the rollback: the new rules stay. Do this only after the new-connection test passed.

```bash
sudo iptables -L INPUT -n -v --line-numbers
```

**[server]** Shows the live INPUT chain with packet counters. Six rules, in the file's order, ending in `REJECT`. The counter on rule 1 grows fastest: it's matching your SSH session.

---

## 2.7 Install and configure WireGuard by hand

### Step 1: Install

```bash
sudo apt install -y wireguard
```

**[server]** Installs `wireguard-tools`: the `wg` command, the `wg-quick` helper script and its systemd unit. The WireGuard kernel module is already part of Ubuntu's kernel.

```bash
wg --version
```

**[server]** Prints the tools version (`wireguard-tools v1.0.20210914` on the reference setup). The tools change rarely: all the work happens in the kernel.

### Step 2: Keys

Everything WireGuard stores lives in `/etc/wireguard`, readable only by root. For the rest of this section, work in a root shell:

```bash
sudo -i
```

**[server]** Opens a root login shell (the prompt ends in `#`). You'll leave it with `exit` at the end of Step 6.

```bash
umask 077 && mkdir -p /etc/wireguard/clients && cd /etc/wireguard
```

**[server, root]** Makes every file you create from now on readable only by root, creates a folder for the Mac's files, and moves into `/etc/wireguard`.

```bash
wg genkey | tee server.key | wg pubkey > server.pub
```

**[server, root]** Generates the server's private key into `server.key` and derives its public key into `server.pub`. A WireGuard private key is 32 random bytes, and the public key is computed from it (Curve25519). Both are printed as 44-character base64 strings.

```bash
wg genkey | tee clients/mac.key | wg pubkey > clients/mac.pub && wg genpsk > clients/mac.psk
```

**[server, root]** Generates your Mac's key pair and a **preshared key** (PSK) for the Mac↔server pair.

Generating the Mac's private key on the server is a shortcut: it lets the server build a complete config file for the Mac. The cost is that the Mac's private key briefly exists in a second place. [Part 3.3](03-mac-client.md#33-clean-up-key-copies) deletes it from the server as soon as the Mac has imported it. [Part 5.6](05-hardening.md#56-keys-safe-storage-and-rotation) covers key storage and rotation.

```bash
WAN_IF=$(ip -o -4 route show to default | awk '{print $5}'); echo "WAN_IF=$WAN_IF"
```

**[server, root]** Detects `<WAN_IF>` again inside the root shell (variables from your earlier shell don't carry over). Check it prints the interface you found in 2.4.

### Step 3: Write `/etc/wireguard/wg0.conf`

```bash
cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = $(cat server.key)
MTU = 1420
PostUp = iptables -I FORWARD 1 -i %i -o $WAN_IF -j ACCEPT
PostUp = iptables -I FORWARD 1 -i $WAN_IF -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
PostUp = iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o $WAN_IF -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -o $WAN_IF -j ACCEPT
PostDown = iptables -D FORWARD -i $WAN_IF -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s 10.8.0.0/24 -o $WAN_IF -j MASQUERADE

### Client mac
[Peer]
PublicKey = $(cat clients/mac.pub)
PresharedKey = $(cat clients/mac.psk)
AllowedIPs = 10.8.0.2/32
EOF
```

**[server, root]** Writes the server config. The heredoc delimiter `EOF` is unquoted, so the shell fills in `$(cat ...)` and `$WAN_IF`. It leaves `%i` alone: `wg-quick` replaces that with the interface name, `wg0`.

```bash
sed -E 's/(PrivateKey|PresharedKey) = .*/\1 = (hidden)/' wg0.conf
```

**[server, root]** Shows the result with the secrets masked. Check that `$WAN_IF` became your real interface name and that `PublicKey` holds a 44-character key. Avoid printing private keys in full, even in your own terminal: scrollback, screen sharing and screenshots leak them.

### Every line explained

An annotated copy of the finished file, with a comment on each line and the forwarding rule Part 5.5 adds later, is in [`server/wg0.conf.example`](../server/wg0.conf.example).

| Line | Meaning |
|---|---|
| `[Interface]` | Settings for this machine's own WireGuard interface. |
| `Address = 10.8.0.1/24` | The server's address inside the tunnel. `wg-quick` runs `ip address add 10.8.0.1/24 dev wg0`, which also creates the route `10.8.0.0/24 dev wg0`. Pick a private range unlikely to collide with home, office or hotel networks. `10.8.0.0/24` is a common choice. |
| `ListenPort = 51820` | The UDP port to listen on, WireGuard's conventional port. It must match the firewall rule in 2.6. |
| `PrivateKey = ...` | The server's identity. Anyone with this key can impersonate your server, so the file is root-only. |
| `MTU = 1420` | The tunnel interface's MTU, explained [below](#why-mtu--1420-is-set-explicitly). |
| `PostUp = iptables -I FORWARD 1 -i %i -o <WAN_IF> -j ACCEPT` | When `wg0` comes up, allow forwarding **from the tunnel to the internet**. `-I FORWARD 1` inserts at the top of the chain, above the final REJECT from 2.6. |
| `PostUp = iptables -I FORWARD 1 -i <WAN_IF> -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT` | Allow **replies** from the internet back into the tunnel, but only for connections your Mac started. Nobody on the internet can open a new connection to your Mac through the server. PostUp lines run in order and each `-I ... 1` lands on top, so this rule ends up first, which suits the busiest rule. |
| `PostUp = iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o <WAN_IF> -j MASQUERADE` | Source NAT: packets from tunnel addresses leaving through `<WAN_IF>` get the server's own address as their source, so websites reply to the server. Conntrack translates the replies back. This is the server doing for your Mac what your home router does for your LAN ([Part 1.1](01-how-vpns-work.md#11-a-packet-without-a-vpn)). |
| `PostDown = ... -D ...` | The same three rules with `-D` (delete), run when `wg0` goes down, so stopping and starting doesn't pile up duplicates. |
| `### Client mac` | A comment: `wg-quick` ignores it. The status script in [Part 3.4](03-mac-client.md#34-a-status-command-on-the-server) reads it to show peers by name. |
| `[Peer]` | One block per client device. |
| `PublicKey = ...` | The Mac's public key: its identity. Only the holder of the matching private key can complete a handshake as this peer. |
| `PresharedKey = ...` | An optional symmetric key mixed into the handshake. If a future quantum computer breaks Curve25519, recorded traffic still stays protected by this key. The same value goes into the Mac's config. |
| `AllowedIPs = 10.8.0.2/32` | Cryptokey routing ([Part 1.4](01-how-vpns-work.md#14-how-wireguard-works)): packets *to* `10.8.0.2` go to this peer, and packets *from* this peer are accepted only if their inner source is `10.8.0.2`. On the server it's always one `/32` per device. |

Deliberately **not** in the server config:

- **No `Endpoint`** for the peer. Your Mac moves between networks and sits behind NAT, so it has no fixed reachable address. The server learns the Mac's current address and port from each authenticated packet it receives (*roaming*) and replies there.
- **No `DNS`.** That's a client setting: it tells the *client* OS which resolver to use while the tunnel is up.
- **No `SaveConfig = true`.** It would make `wg-quick` overwrite your hand-written file with the live state on every stop, losing your comments.

#### Why `MTU = 1420` is set explicitly

Without an `MTU` line, `wg-quick` picks one itself: the MTU of the interface used to reach the internet, minus 80 bytes of worst-case overhead ([Part 1.2](01-how-vpns-work.md#12-tunnelling-and-encapsulation)). On a normal 1500-byte interface that gives 1420 anyway, so on most VPSes the line changes nothing. It's there so the tunnel MTU doesn't depend on the server's network card.

Some cloud providers use **jumbo frames** (MTU 9000) inside their own network. There, `wg-quick` would choose 8920. The server would then put up to 8920-byte packets into the tunnel. Each becomes an outer UDP packet far bigger than the 1500 bytes the internet path carries, so it gets fragmented, and fragments are often dropped, especially on mobile networks. The symptom is a tunnel that handshakes and pings fine, but stalls on large downloads. [Part 7.5](07-troubleshooting.md#75-mtu-problems-in-depth) covers MTU problems in depth.

### Step 4: Enable IP forwarding

By default, Linux is a host, not a router: it drops packets that arrive on one interface addressed to somewhere else. A VPN server must forward them from `wg0` to `<WAN_IF>`.

```bash
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-wireguard.conf
```

**[server, root]** Turns on IPv4 forwarding persistently: files in `/etc/sysctl.d/` are applied at every boot.

```bash
sysctl --system | grep ip_forward
```

**[server, root]** Applies all sysctl files now and confirms `net.ipv4.ip_forward = 1`.

Forwarding is now *possible*, but the firewall still decides *what* gets forwarded. The final FORWARD REJECT from 2.6 blocks everything except what the PostUp rules allow.

### Step 5: Start WireGuard with systemd

```bash
systemctl enable --now wg-quick@wg0
```

**[server, root]** Starts the tunnel now and at every boot. `wg-quick@.service` is a template unit, and the part after `@` names the config: `/etc/wireguard/wg0.conf`.

```bash
systemctl status wg-quick@wg0 --no-pager
```

**[server, root]** Should show `active (exited)`. That's correct: `wg-quick` is a script that configures the kernel and exits. The kernel keeps the interface running, with no WireGuard process left.

```bash
wg show
```

**[server, root]** Shows the interface (its public key and `listening port: 51820`) and one peer: the Mac's public key with `allowed ips: 10.8.0.2/32`. There's no `latest handshake` yet, because the Mac hasn't connected.

```bash
ip link show wg0 | grep -o 'mtu [0-9]*'
```

**[server, root]** Prints `mtu 1420`.

```bash
iptables -L FORWARD -n -v --line-numbers
```

**[server, root]** Shows three rules: the `RELATED,ESTABLISHED` accept and the `wg0 → <WAN_IF>` accept from PostUp, above the final REJECT from `rules.v4`.

```bash
iptables -t nat -S POSTROUTING | grep -c MASQUERADE
```

**[server, root]** Counts the NAT rules. It must print **`1`**. A `2` means a stop/start went wrong and left a duplicate behind (see the warning at the end of this section). Get used to running this check after every change that touches WireGuard or the firewall.

```bash
ss -uln 'sport = :51820'
```

**[server, root]** Shows UDP sockets on port 51820, on `0.0.0.0` (IPv4) and `[::]` (IPv6). No process name appears, because the socket belongs to the kernel, not to a program.

### Step 6: Build the Mac's config file

```bash
SERVER_IP=$(curl -4 -s https://ifconfig.me); echo "$SERVER_IP"
```

**[server, root]** Gets the server's public IPv4 address as the internet sees it. It must match `<SERVER_PUBLIC_IP>`.

```bash
cat > clients/mac.conf <<EOF
[Interface]
PrivateKey = $(cat clients/mac.key)
Address = 10.8.0.2/32
DNS = 1.1.1.1, 1.0.0.1

[Peer]
PublicKey = $(cat server.pub)
PresharedKey = $(cat clients/mac.psk)
Endpoint = $SERVER_IP:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
EOF
```

**[server, root]** Writes the Mac's full-tunnel config: all IPv4 and IPv6 traffic into the tunnel, and DNS through Cloudflare's resolvers (Part 8 replaces them with your own). [Part 3.1](03-mac-client.md#31-the-client-config-line-by-line) explains every line.

```bash
exit
```

**[server, root]** Leaves the root shell.

The config contains the Mac's private key, so it stays in the root-only `clients/` folder until Part 3 copies it to your Mac over SSH and then deletes it.

### Changing things later

**Adding or removing a peer** doesn't need a restart. Edit the `[Peer]` blocks in `wg0.conf`, then:

```bash
sudo bash -c 'wg syncconf wg0 <(wg-quick strip wg0)'
```

**[server]** Applies peer changes to the running interface without dropping existing connections. `wg-quick strip` removes the lines only `wg-quick` understands (`Address`, `MTU`, `PostUp`...), and `wg syncconf` applies just the differences.

**Changing `[Interface]` lines, especially `PostUp`/`PostDown`,** needs a stop and a start, and the order matters:

> ⚠️ **Stop → edit → start. Never edit → restart.** `wg-quick down` reads the PostDown lines from the file **on disk**, and it aborts at the first hook that fails. If you edit a rule first, PostDown tries to delete the *new* rule, which doesn't exist yet. It fails and aborts, and the *old* rules stay. Then PostUp adds its rules again, and you have duplicates, typically two MASQUERADE rules. Stop with the old file, edit, then start with the new one.

> ⚠️ **Firewall rules that persist.**
> - **Never run `netfilter-persistent save`** (or `iptables-save > /etc/iptables/rules.v4`) **while `wg0` is up.** It writes WireGuard's live PostUp rules into `rules.v4`. At the next boot they'd be loaded from the file *and* added again by PostUp. Edit the rules files by hand instead.
> - **Never run `iptables-restore` and then `systemctl restart wg-quick@wg0`.** The restore replaces the filter table, which removes WireGuard's FORWARD rules but leaves its NAT rule. The restart's PostDown then fails on the missing FORWARD rule and aborts before deleting the NAT rule, and PostUp adds a second one. Reload the firewall as *stop WireGuard → restore → start WireGuard* instead.
> - After any such change: `sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE` must print `1`.

Right now you reach SSH over the public IP, so stopping WireGuard doesn't cut you off. From Part 5 on, SSH runs *through* the tunnel, and stopping `wg0` kills your session mid-command. [Part 5.2](05-hardening.md#52-ssh-only-through-the-tunnel) turns these rules into the full procedure: a revert timer plus a server-side job that does stop → change → start on its own.

---

## Checkpoint

You now have:

- An Ubuntu 24.04 VPS you reach with `ssh vpn-public`, and a way back in through the provider's console or rescue mode.
- A firewall loaded at boot from `/etc/iptables/rules.v4` and `rules.v6`: only TCP 22 and UDP 51820 open to the internet, forwarding rejected by default.
- `wg-quick@wg0` enabled and running, with one peer, `mac` (`10.8.0.2/32`), and exactly one MASQUERADE rule.
- IP forwarding persisted in `/etc/sysctl.d/99-wireguard.conf`.
- `/etc/wireguard/clients/mac.conf`, ready for Part 3.

Prove it from your Mac:

```bash
ssh vpn-public 'sudo wg show wg0 listen-port; sudo wg show wg0 allowed-ips; sudo iptables -t nat -S POSTROUTING | grep -c MASQUERADE; systemctl is-enabled wg-quick@wg0 netfilter-persistent'
```

**[mac]** Should print `51820`, the Mac's public key followed by `10.8.0.2/32`, then `1`, then `enabled` twice.

What you **can't** test yet is whether UDP 51820 is reachable from the internet. `nc -vzu <SERVER_PUBLIC_IP> 51820` reports "succeeded" whether the port is open or not: UDP has no handshake, and WireGuard doesn't answer packets without a valid key. The real test is the first handshake in Part 3. If it doesn't happen, this command shows whether the Mac's packets reach the server at all:

```bash
sudo tcpdump -ni any udp port 51820
```

**[server]** Prints every WireGuard packet arriving or leaving. Packets arriving means any cloud firewall lets them through; nothing at all points at a cloud firewall or the Mac's side. Stop it with Ctrl-C.

### Self-test (answers in [answers.md](answers.md#part-2))

1. The Mac gets no handshake. In case A, `tcpdump` on the server shows nothing arriving. In case B, it shows the Mac's packets arriving and ICMP errors going back. Which firewall is responsible in each case?
2. Why do the FORWARD and NAT rules live in `PostUp`/`PostDown` rather than in `rules.v4`, and what goes wrong if you run `netfilter-persistent save` while `wg0` is up?
3. You change the interface name in the MASQUERADE `PostUp` and `PostDown` lines of `wg0.conf`, then run `systemctl restart wg-quick@wg0`. Afterwards there are two MASQUERADE rules. Why, and what order of steps avoids it?
4. Why does the server's `[Peer]` block have no `Endpoint`, and how does the server know where to send packets for the Mac?
5. Your server's network card has MTU 1500, so `wg-quick` would choose 1420 anyway. Why set `MTU = 1420` explicitly, and what goes wrong on a provider whose internal network uses 9000-byte frames?

[← Part 1](01-how-vpns-work.md) · [Course home](../README.md) · [Next: Part 3, Mac client →](03-mac-client.md)
