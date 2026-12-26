#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Runs on your MAC (Part 6.1). Pulls the server's configuration over SSH with sudo tar and
# stores it encrypted with age. Nothing unencrypted touches your disk.
#
# Always backed up (the script fails if they're missing), from Part 2:
#   /etc/wireguard, /etc/iptables/rules.v4, /etc/sysctl.d/99-wireguard.conf
# Also backed up if present (skipped with a note otherwise), the Part 5 hardening:
#   /etc/iptables/rules.v6                       IPv6 firewall
#   /etc/ssh/sshd_config.d/10-hardening.conf     SSH keys-only settings (5.1)
#   /etc/fail2ban/jail.local                     fail2ban jail (5.3)
#   /etc/apt/apt.conf.d/52unattended-reboot      automatic reboots (5.4)
# and the Part 6.2 monitoring (vnStat's traffic history is not included: it's only statistics):
#   /etc/wg-monitor.env                          Healthchecks ping URLs + traffic cap
#   /usr/local/sbin/wg-healthcheck, wg-traffic-check
#   /etc/systemd/system/wg-healthcheck.{service,timer}, wg-traffic-check.{service,timer}
# and AdGuard Home (Part 8), config only: data/ (query log = browsing history, stats, filter
# lists) is left out on purpose; the binary is reinstalled from the release (Part 8.11):
#   /opt/AdGuardHome/AdGuardHome.yaml            settings, incl. the dashboard password hash
#   /etc/systemd/system/AdGuardHome.service, AdGuardHome.service.d/override.conf
# and the read-only agent of the optional Mac control panel (Part 9), if you installed it:
#   /usr/local/sbin/vpnpanel-agent
#
# One-time setup on the Mac (Part 6.1):
#   brew install age
#   mkdir -p ~/.config/age && age-keygen -o ~/.config/age/vpn-backup.key
#   age-keygen -y ~/.config/age/vpn-backup.key > ~/.config/age/vpn-backup.pub
#   (store a copy of vpn-backup.key in your password manager: without it backups are useless)
#
# Usage, from the repository folder:  ./server/backup.sh [ssh-host-alias]
#   default alias: vpn (from ~/.ssh/config, Part 2.4)
# Optional environment: OUT_DIR (default ~/vpn-backups), AGE_RECIPIENTS (default
#   ~/.config/age/vpn-backup.pub), AGE_IDENTITY (default ~/.config/age/vpn-backup.key).
# Restore and the restore drill: Part 6.1 and 6.4.
set -euo pipefail

HOST="${1:-vpn}"
RECIPIENTS="${AGE_RECIPIENTS:-$HOME/.config/age/vpn-backup.pub}"
OUT_DIR="${OUT_DIR:-$HOME/vpn-backups}"

command -v age >/dev/null || { echo "Install age first: brew install age" >&2; exit 1; }
[[ -f "$RECIPIENTS" ]] || { echo "Missing $RECIPIENTS (see setup at top of this script)." >&2; exit 1; }

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
umask 077   # the encrypted file is still private: only you can read it
OUT="$OUT_DIR/wg-backup-$(date +%Y%m%d-%H%M%S).tar.gz.age"
# Don't leave a half-written backup behind if anything below fails.
trap 'rm -f "$OUT"' ERR

# Runs on the server: required paths, plus each optional path that exists.
# shellcheck disable=SC2016  # $@ and $f must expand on the server, not here
REMOTE='set -- etc/wireguard etc/iptables/rules.v4 etc/sysctl.d/99-wireguard.conf
for f in etc/iptables/rules.v6 etc/ssh/sshd_config.d/10-hardening.conf \
         etc/fail2ban/jail.local etc/apt/apt.conf.d/52unattended-reboot \
         etc/wg-monitor.env usr/local/sbin/wg-healthcheck usr/local/sbin/wg-traffic-check \
         etc/systemd/system/wg-healthcheck.service etc/systemd/system/wg-healthcheck.timer \
         etc/systemd/system/wg-traffic-check.service etc/systemd/system/wg-traffic-check.timer \
         opt/AdGuardHome/AdGuardHome.yaml etc/systemd/system/AdGuardHome.service \
         etc/systemd/system/AdGuardHome.service.d/override.conf \
         usr/local/sbin/vpnpanel-agent; do
  if sudo test -e "/$f"; then set -- "$@" "$f"; else echo "backup.sh: skipping /$f (not on this server)" >&2; fi
done
sudo tar -czf - -C / "$@"'

# shellcheck disable=SC2029  # the remote command is intentionally a fixed string
ssh "$HOST" "$REMOTE" | age -R "$RECIPIENTS" >"$OUT"
trap - ERR

echo "Encrypted backup saved: $OUT"
echo "Contents:"
age -d -i "${AGE_IDENTITY:-$HOME/.config/age/vpn-backup.key}" "$OUT" | tar -tzf -
