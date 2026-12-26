# Part 3: Mac client

[← Part 2](02-server-setup.md) · [Course home](../README.md) · [Next: Part 4, verify →](04-verify.md)

**What you'll do:** read the Mac's config file line by line, import it into the official WireGuard app, bring the tunnel up for the first time, delete the extra copies of the Mac's private key, and install a small status command on the server.

**Time:** 15–20 minutes.

**You need:** the server from [Part 2](02-server-setup.md), with `/etc/wireguard/clients/mac.conf` on it, and the `vpn-public` and `vpn` SSH aliases from [2.4](02-server-setup.md#24-first-login-and-updates). Also a copy of this repository on your Mac (see the [README](../README.md#repository-layout)), for the status script in 3.4.

## Contents

- [3.1 The client config, line by line](#31-the-client-config-line-by-line)
- [3.2 Import it into the WireGuard app](#32-import-it-into-the-wireguard-app)
- [3.3 Clean up key copies](#33-clean-up-key-copies)
- [3.4 A status command on the server](#34-a-status-command-on-the-server)
- [Checkpoint](#checkpoint)

---

## 3.1 The client config, line by line

This is the `mac.conf` you built in [Part 2, Step 6](02-server-setup.md#step-6-build-the-macs-config-file), with the secrets replaced by placeholders:

```ini
[Interface]
PrivateKey = <MAC_PRIVATE_KEY>
Address = 10.8.0.2/32
DNS = 1.1.1.1, 1.0.0.1

[Peer]
PublicKey = <SERVER_PUBLIC_KEY>
PresharedKey = <MAC_PRESHARED_KEY>
Endpoint = <SERVER_PUBLIC_IP>:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

It mirrors the server's config. Each side has its own private key in `[Interface]` and the other side's public key in `[Peer]`.

| Line | Meaning |
|---|---|
| `[Interface]` | Settings for the Mac's own tunnel interface (a `utun` device on macOS). |
| `PrivateKey` | The Mac's identity. Anyone who has it can connect to your server as your Mac, so it lives only in this config. |
| `Address = 10.8.0.2/32` | The Mac's address inside the tunnel. It **must** match the `AllowedIPs` the server lists for this peer (`10.8.0.2/32`). The server checks the inner source address of every decrypted packet against that list ([Part 1.4](01-how-vpns-work.md#cryptokey-routing-allowedips-does-two-jobs)). With any other address, the handshake still succeeds, but the server silently drops every data packet. |
| `DNS = 1.1.1.1, 1.0.0.1` | While the tunnel is up, macOS sends DNS queries to these resolvers (Cloudflare). Both addresses fall inside `0.0.0.0/0`, so the queries travel **inside** the tunnel, and your Wi-Fi and ISP can't see which names you look up. [Part 8](08-adguard-home.md) swaps them for your own resolver on the server. |
| `[Peer]` | The server, the only peer this Mac talks to. |
| `PublicKey` | The server's public key. The Mac encrypts its first handshake message to this key, so only the real server can answer it. If one character is wrong, no handshake ever completes. |
| `PresharedKey` | The same extra symmetric key as in the server's `[Peer]` block for the Mac. If the two don't match, there's no handshake. |
| `Endpoint = <SERVER_PUBLIC_IP>:51820` | Where the Mac sends its encrypted UDP packets. Unlike the server, the Mac needs an endpoint: the server has a fixed public address, the Mac doesn't. |
| `AllowedIPs = 0.0.0.0/0, ::/0` | **Full tunnel.** On the client this works like a routing table: every IPv4 *and* IPv6 destination goes into the tunnel. The reference server has no IPv6, so the `::/0` part isn't there to carry IPv6. It's there so IPv6 can't leak around the tunnel ([Part 1.5](01-how-vpns-work.md#ipv6-leaks)). |
| `PersistentKeepalive = 25` | Send an empty authenticated packet every 25 seconds. Your Mac usually sits behind NAT (your router, sometimes also your ISP's CGNAT), and NAT devices forget idle UDP mappings after somewhere between seconds and minutes. Without the keepalive, the server couldn't reach your Mac after a quiet period. The cost is a few bytes every 25 seconds. |

The annotated template of this file is [`server/client-full-tunnel.conf.example`](../server/client-full-tunnel.conf.example).

---

## 3.2 Import it into the WireGuard app

### Install the app

Install **WireGuard** from the Mac App Store. The publisher must be **WireGuard Development Team**. Other "WireGuard VPN" apps from other publishers are something else entirely.

On macOS, the app runs WireGuard as a *Network Extension*: a system component that creates the `utun` interface and handles the packets. The app itself is only the manager. Closing its window, or even quitting the app, leaves an active tunnel running.

### Copy the config to your Mac

```bash
(umask 077; ssh vpn-public 'sudo cat /etc/wireguard/clients/mac.conf' > ~/Downloads/wg-vpn.conf)
```

**[mac]** Streams the config over SSH into a file that only your user can read. `umask 077` applies only inside the parentheses. The tunnel isn't up yet, so this uses `vpn-public`.

Two details:

- **The file name becomes the tunnel's name in the app.** This course calls the tunnel `wg-vpn`, and later parts use that name in commands such as `scutil --nc stop wg-vpn`. If you choose another name, use yours there.
- **`~/Downloads` on purpose:** if you use iCloud Drive's "Desktop & Documents Folders" option, files on the Desktop or in Documents are uploaded to iCloud. Your Downloads folder isn't. This file holds your private key.

### Import and activate

1. Open the WireGuard app. It shows an icon in the menu bar. Choose **Manage Tunnels** from that icon's menu to open the main window.
2. Click **Import tunnel(s) from file** (also in the menu bar icon's menu as **Import Tunnel(s) from File…**) and choose `~/Downloads/wg-vpn.conf`.
3. macOS asks whether **WireGuard** may **add VPN configurations**. Allow it and confirm with Touch ID or your password. This is what installs the Network Extension.
4. Select `wg-vpn` and click **Activate**.

The tunnel also shows up in **System Settings → VPN**, because macOS manages it like any other VPN.

### The first handshake

```bash
curl -4 -s https://ifconfig.me; echo
```

**[mac]** Prints the public IPv4 address that websites now see. It must be `<SERVER_PUBLIC_IP>`. If it does, the handshake worked, and forwarding and NAT on the server work too.

From now on the tunnel is up, so use the normal alias:

```bash
ssh vpn 'sudo wg show wg0'
```

**[mac]** Connects to the server through the tunnel (`10.8.0.1`) and shows WireGuard's state. There's no new host-key question, because `HostKeyAlias` from 2.4 checks the key you already accepted for `vpn-public`.

What to look for in the `peer` section:

- `endpoint`: your Mac's current public address and port as the server sees them. Behind a home router, that's the router's public address (or your ISP's CGNAT address), not the Mac's own Wi-Fi address. The server learned it from your Mac's packets: you never configured it.
- `latest handshake`: a few seconds ago.
- `transfer`: bytes received and sent, both growing.

The app shows the same information on the Mac's side: **Latest handshake**, **Data received** and **Data sent** in the main window.

**No handshake?** The `curl` command hangs or still prints your own address, and the app shows data sent but nothing received. Then run the `tcpdump` command from the [Part 2 checkpoint](02-server-setup.md#checkpoint) on the server over `ssh vpn-public`, and see [Part 7.4](07-troubleshooting.md#74-reading-a-failing-capture). The WireGuard app's log (**View Log** in the menu bar icon's menu) shows handshake attempts from the Mac's side.

---

## 3.3 Clean up key copies

The Mac's private key now exists in three places: the app (which keeps the config in the macOS Keychain), `~/Downloads/wg-vpn.conf`, and the server. Only the first is needed.

```bash
rm ~/Downloads/wg-vpn.conf
```

**[mac]** Deletes the downloaded config. The app has its own copy.

```bash
ssh vpn 'sudo rm /etc/wireguard/clients/mac.conf /etc/wireguard/clients/mac.key'
```

**[mac]** Deletes the Mac's full config and private key from the server.

```bash
ssh vpn 'sudo ls -l /etc/wireguard/clients/'
```

**[mac]** Should list only `mac.psk` and `mac.pub`, both `-rw-------` and owned by root.

Why the server still works without `mac.key`: to recognize your Mac, the server needs the Mac's **public** key, and the PSK is a shared secret both sides must hold. Both are already in `wg0.conf`. The private key is only for proving *you* are the Mac, which is the Mac's job. Keeping `mac.pub` and `mac.psk` in `clients/` is just bookkeeping: they're the values to look for if you ever need to find or replace this peer.

A few more places a private key ends up without you noticing:

- **Exports.** The app's **Export Tunnels to Zip…** writes every config, private keys included, into an unencrypted zip file.
- **Chat, email and notes.** Never send a config to yourself "for later".
- **Screenshots and screen sharing** of the app's edit view, or of `cat` output.

On SSDs, `rm` doesn't guarantee the data is physically erased. With FileVault on, leftover blocks on your Mac are encrypted at rest. On the server, you can't know how the provider's storage handles deleted blocks. The bigger risk is the copies you forget about. [Part 5.6](05-hardening.md#56-keys-safe-storage-and-rotation) covers where keys should live and when to rotate them.

---

## 3.4 A status command on the server

`wg show` identifies peers by public key, which is hard to read. [`server/wg-status.sh`](../server/wg-status.sh) prints one line per peer, with the name from the `### Client <name>` comment in `wg0.conf` ([Part 2, Step 3](02-server-setup.md#step-3-write-etcwireguardwg0conf)). Read it first: it's short.

```bash
scp server/wg-status.sh vpn:
```

**[mac]** Copies the script to your home directory on the server. Run it from the root of your copy of this repository.

```bash
ssh vpn 'sudo install -m 750 -o root -g root wg-status.sh /usr/local/sbin/ && rm wg-status.sh'
```

**[mac]** Installs it as a root-owned command that only root can run (`750`), then deletes the uploaded copy. `/usr/local/sbin` is where locally installed admin commands belong, and it's in root's `PATH`.

```bash
ssh vpn 'sudo wg-status.sh'
```

**[mac]** Prints a header line and one line for `mac`: its tunnel IP (`10.8.0.2`), current endpoint, how long ago the last handshake was, and the bytes received and sent. A `?` in the `NAME` column means the peer's `[Peer]` block has no `### Client` comment above it.

---

## Checkpoint

You now have:

- The `wg-vpn` tunnel in the WireGuard app on your Mac, active, with all traffic going through the server.
- No extra copies of the Mac's private key: not in `~/Downloads`, not on the server.
- `wg-status.sh` installed on the server.

Prove it from your Mac:

```bash
curl -4 -s https://ifconfig.me; echo; ssh vpn 'sudo wg-status.sh; sudo ls /etc/wireguard/clients/'
```

**[mac]** Should print `<SERVER_PUBLIC_IP>`, then the status table with `mac` and a handshake less than about 3 minutes old, then just `mac.psk` and `mac.pub`.

[Part 4](04-verify.md) checks that the tunnel really protects you: DNS, IPv6, MTU and speed.

### Self-test (answers in [answers.md](answers.md#part-3))

1. Why does the Mac's config need `PersistentKeepalive`, while the server's `[Peer]` block for the Mac has none?
2. After 3.3, the server no longer has `mac.key`. Why does the tunnel keep working, and what does the server still hold for your Mac?
3. The Mac's config says `DNS = 1.1.1.1, 1.0.0.1`. Who can see your DNS queries while the tunnel is up? What would change if `AllowedIPs` were only `10.8.0.0/24`?
4. You mistype one character of the server's `PublicKey` in the Mac's config. What do you see on the Mac, and what does the server see?
5. You change the Mac's `Address` to `10.8.0.5/32` but leave the server's `AllowedIPs` at `10.8.0.2/32`. The app shows a recent handshake, yet no website loads. Why?

[← Part 2](02-server-setup.md) · [Course home](../README.md) · [Next: Part 4, verify →](04-verify.md)
