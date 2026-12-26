#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Runs on your MAC, once a month (Part 6.3), with the tunnel on. A read-only health report:
# on the server (over SSH, as root via sudo): WireGuard and peers, firewall sanity, pending
# updates and reboots, failed units and errors, disk, the Part 6.2 monitoring timers and
# traffic, AdGuard Home if installed (Part 8); on the Mac: exit IP, backup age, age identity.
# It changes nothing; fix what it flags by hand. Each line starts with OK, WARN or INFO.
#
# Usage, from the repository folder:  ./server/monthly-check.sh [ssh-host-alias]
#   default alias: vpn (from ~/.ssh/config, Part 2.4)
# Optional environment: OUT_DIR (default ~/vpn-backups), AGE_IDENTITY (default
#   ~/.config/age/vpn-backup.key), BACKUP_MAX_DAYS (default 35).
# Exit code: 0 if there are no WARN lines, 1 otherwise.
set -uo pipefail

HOST="${1:-vpn}"
OUT_DIR="${OUT_DIR:-$HOME/vpn-backups}"
AGE_KEY="${AGE_IDENTITY:-$HOME/.config/age/vpn-backup.key}"
BACKUP_MAX_DAYS="${BACKUP_MAX_DAYS:-35}"

# The server part runs as root (sudo bash) and prints one line per check.
SERVER_REPORT=$(ssh "$HOST" 'sudo bash -s' <<'REMOTE'
ok()   { echo "OK    $*"; }
warn() { echo "WARN  $*"; }
info() { echo "INFO  $*"; }
WG_IF=wg0
CONF=/etc/wireguard/$WG_IF.conf
WAN_IF=$(ip -o -4 route show to default | awk '{print $5; exit}')

echo "== Server: $(hostname), $(lsb_release -ds 2>/dev/null), up $(uptime -p | sed 's/^up //')"

# WireGuard: service up; the live peers match wg0.conf; every live peer has a name.
if systemctl is-active --quiet "wg-quick@$WG_IF"; then ok "wg-quick@$WG_IF is active"
else warn "wg-quick@$WG_IF is NOT active (systemctl status wg-quick@$WG_IF)"; fi
live=$(wg show "$WG_IF" peers 2>/dev/null | wc -l)
saved=$(grep -c '^\[Peer\]' "$CONF" 2>/dev/null)
if [ "$live" -eq "$saved" ]; then ok "$live peer(s) live, $saved in $CONF"
else warn "$live peer(s) live but $saved in $CONF (a wg set that was never saved?)"; fi
if command -v wg-status.sh >/dev/null; then
  status=$(wg-status.sh 2>&1)
  echo "$status" | sed 's/^/      /'
  if echo "$status" | awk 'NR > 1 && $1 == "?" {found = 1} END {exit !found}'; then
    warn "a live peer has no '### Client <name>' comment in $CONF: unknown device?"
  fi
fi

# Firewall: one MASQUERADE (Part 2.7 trap), SSH accepted only on wg0 (5.2), INPUT ends in REJECT/DROP.
masq=$(iptables -t nat -S POSTROUTING | grep -c MASQUERADE)
if [ "$masq" -eq 1 ]; then ok "exactly 1 MASQUERADE rule"
else warn "$masq MASQUERADE rules, expected 1 (Part 2.7 and 5.2: never iptables-restore then restart wg)"; fi
open22=$(iptables -S INPUT | grep -E -- '--dport 22( |$)' | grep -- '-j ACCEPT' | grep -v -- "-i $WG_IF")
if [ -z "$open22" ]; then ok "SSH (22) is accepted only on $WG_IF"
else warn "SSH accepted outside $WG_IF: $open22"; fi
policy=$(iptables -S INPUT | head -1)
if iptables -S INPUT | tail -1 | grep -qE -- '-j (REJECT|DROP)' || [ "$policy" = "-P INPUT DROP" ]; then
  ok "INPUT ends in REJECT/DROP"
else warn "INPUT has no final REJECT/DROP: everything not matched is accepted"; fi

# Updates: unattended-upgrades ran recently, no security update left, no reboot pending.
log=/var/log/unattended-upgrades/unattended-upgrades.log
last_run=$(grep -h 'INFO Starting unattended upgrades script' "$log" 2>/dev/null | tail -1 | cut -c1-19)
if [ -n "$last_run" ]; then
  age_d=$(( ($(date +%s) - $(date -d "$last_run" +%s)) / 86400 ))
  if [ "$age_d" -le 2 ]; then ok "unattended-upgrades last ran $last_run UTC"
  else warn "unattended-upgrades last ran $age_d days ago ($last_run): systemctl list-timers 'apt-daily*'"; fi
else warn "no unattended-upgrades run found in $log"; fi
lists=$(date -r /var/lib/apt/periodic/update-success-stamp '+%F %H:%M' 2>/dev/null || echo unknown)
upg=$(apt list --upgradable 2>/dev/null | grep -c /)
sec=$(apt list --upgradable 2>/dev/null | grep -c -- '-security')
if [ "$sec" -gt 0 ]; then warn "$sec security update(s) not installed yet (held back or phased?): apt list --upgradable"
else ok "no security updates waiting (package lists from $lists UTC)"; fi
[ "$upg" -gt 0 ] && info "$upg update(s) waiting in total: the monthly full-upgrade installs them (Part 6.3)"
if [ -f /run/reboot-required ]; then
  warn "reboot pending for: $(tr '\n' ' ' </run/reboot-required.pkgs 2>/dev/null)(tonight's auto-reboot should take it, or reboot now: Part 6.3)"
else ok "no reboot pending"; fi
newest=$(ls /boot/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1)
if [ "$newest" = "$(uname -r)" ]; then ok "running the newest installed kernel ($newest)"
else warn "running kernel $(uname -r), newest installed is $newest: reboot"; fi

# Health: failed units, logged errors, disk, memory.
failed=$(systemctl --failed --no-legend --plain | awk '{print $1}' | tr '\n' ' ')
if [ -z "$failed" ]; then ok "no failed systemd units"
else warn "failed units: $failed(systemctl status <unit>; clear with systemctl reset-failed <unit>)"; fi
errs=$(journalctl -p err --since "31 days ago" -q --no-pager 2>/dev/null | wc -l)
info "$errs error-level journal line(s) in 31 days (look: journalctl -p err --since '31 days ago')"
disk=$(df --output=pcent / | tail -1 | tr -dc '0-9')
if [ "$disk" -lt 80 ]; then ok "root disk ${disk}% used"; else warn "root disk ${disk}% used: apt clean; journalctl --vacuum-size=200M"; fi
info "memory available: $(free -m | awk '/^Mem:/ {print $7}') MB of $(free -m | awk '/^Mem:/ {print $2}') MB"

# Monitoring (Part 6.2): both timers active and their last run succeeded.
for u in wg-healthcheck wg-traffic-check; do
  if ! systemctl cat "$u.timer" >/dev/null 2>&1; then info "$u.timer not installed (Part 6.2)"; continue; fi
  res=$(systemctl show -p Result --value "$u.service")
  if systemctl is-active --quiet "$u.timer" && [ "$res" = success ]; then ok "$u.timer active, last run: $res"
  else warn "$u.timer $(systemctl is-active "$u.timer"), last run: $res (journalctl -u $u.service)"; fi
done

# AdGuard Home (Part 8), only if installed: up, resolving, blocking, tunnel-only, up to date.
# It is not an apt package, so unattended-upgrades never updates it.
AGH=/opt/AdGuardHome/AdGuardHome
if [ -x "$AGH" ]; then
  dns_ip=$(ip -o -4 addr show "$WG_IF" | awk '{sub(/\/.*/, "", $4); print $4; exit}')
  if systemctl is-active --quiet AdGuardHome; then ok "AdGuardHome is active"
  else warn "AdGuardHome is NOT active: clients with DNS = $dns_ip can't resolve (journalctl -u AdGuardHome)"; fi
  if [ -n "$(dig +short +time=3 +tries=1 @"$dns_ip" example.org A 2>/dev/null | grep -E '^[0-9.]+$')" ]; then
    ok "AdGuard Home resolves example.org on $dns_ip"
  else warn "AdGuard Home on $dns_ip did not resolve example.org (upstream down? dashboard > Settings > DNS)"; fi
  blocked=$(dig +short +time=3 +tries=1 @"$dns_ip" doubleclick.net A 2>/dev/null | head -1)
  if [ "$blocked" = 0.0.0.0 ]; then ok "AdGuard Home blocks doubleclick.net"
  else warn "doubleclick.net answered '$blocked', expected 0.0.0.0 (protection off, or filter lists missing?)"; fi
  open_dns=$(iptables -S INPUT | grep -E -- '--dport (53|80)( |$)' | grep -- '-j ACCEPT' | grep -v -- "-i $WG_IF")
  if [ -z "$open_dns" ]; then ok "DNS (53) and dashboard (80) are accepted only on $WG_IF"
  else warn "DNS/dashboard accepted outside $WG_IF (open resolver?): $open_dns"; fi
  have=$("$AGH" --version 2>/dev/null | awk '{print $NF}')
  latest=$(curl -s -m 10 -o /dev/null -w '%{redirect_url}' https://github.com/AdguardTeam/AdGuardHome/releases/latest | sed 's#.*/##')
  if [ -z "$latest" ]; then info "AdGuard Home $have (couldn't look up the latest release)"
  elif [ "$have" = "$latest" ]; then ok "AdGuard Home $have is the latest release"
  else warn "AdGuard Home $have installed, $latest released: update it (Part 8.11)"; fi
fi

# Traffic and SSH attempts: for your eyes, the Part 6.2 alert covers the allowance.
if command -v vnstat >/dev/null; then
  cap=$(sed -n 's/^TRAFFIC_CAP_GB=//p' /etc/wg-monitor.env 2>/dev/null)
  info "traffic on $WAN_IF, last 2 months (allowance: ${cap:-unknown} GB):"
  vnstat -i "$WAN_IF" -m 2 | sed -n '/^ *[0-9]\{4\}-[0-9][0-9]/p' | sed 's/^ */      /'
fi
if command -v fail2ban-client >/dev/null; then
  info "fail2ban sshd: $(fail2ban-client status sshd 2>/dev/null | awk -F'\t' '/Currently banned|Total banned/ {gsub(/^[ |`-]+/, "", $1); printf "%s %s  ", $1, $2}')"
fi
keys=$(cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null | grep -cE '^(ssh-|ecdsa-|sk-)')
info "$keys SSH key(s) authorized (should equal the devices you manage the server from)"
REMOTE
)
ssh_rc=$?
echo "$SERVER_REPORT"
warns=$(grep -c '^WARN' <<<"$SERVER_REPORT")
if [ "$ssh_rc" -ne 0 ] && [ -z "$SERVER_REPORT" ]; then
  echo "WARN  could not run the server checks over 'ssh $HOST' (tunnel down?)"; warns=$((warns + 1))
fi

echo "== Mac"
mac_ip=$(curl -4 -s -m 10 https://ifconfig.me)
srv_ip=$(ssh "$HOST" 'curl -4 -s -m 10 https://ifconfig.me')
if [ -n "$mac_ip" ] && [ "$mac_ip" = "$srv_ip" ]; then echo "OK    the Mac's traffic leaves via the server ($mac_ip)"
else echo "WARN  Mac's public IP is '$mac_ip', the server's is '$srv_ip' (tunnel off, or a split tunnel?)"; warns=$((warns + 1)); fi
newest=$(ls -t "$OUT_DIR"/wg-backup-*.age 2>/dev/null | head -1)
if [ -z "$newest" ]; then
  echo "WARN  no backup in $OUT_DIR (run backup.sh)"; warns=$((warns + 1))
else
  mtime=$(stat -f %m "$newest" 2>/dev/null || stat -c %Y "$newest")
  days=$(( ($(date +%s) - mtime) / 86400 ))
  count=$(ls "$OUT_DIR"/wg-backup-*.age | wc -l | tr -d ' ')
  if [ "$days" -le "$BACKUP_MAX_DAYS" ]; then echo "OK    newest backup is $days day(s) old ($count in $OUT_DIR): $(basename "$newest")"
  else echo "WARN  newest backup is $days days old (run backup.sh)"; warns=$((warns + 1)); fi
fi
if [ -f "$AGE_KEY" ]; then echo "OK    age key present ($AGE_KEY), $(age --version 2>/dev/null || echo 'age NOT installed')"
else echo "WARN  age key $AGE_KEY missing: restore it from your password manager"; warns=$((warns + 1)); fi

echo "== $warns warning(s)"
[ "$warns" -eq 0 ]
