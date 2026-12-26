#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Runs on the SERVER. Human-readable WireGuard status: one line per peer with its name
# from wg0.conf ("### Client <name>" comments), tunnel IP, endpoint, last handshake age
# and traffic. Read-only.
# Install (Part 3.4): sudo install -m 750 -o root -g root wg-status.sh /usr/local/sbin/
# Usage:  sudo wg-status.sh          (another interface: sudo WG_IF=wg1 wg-status.sh)
set -euo pipefail

WG_IF="${WG_IF:-wg0}"
CONF="/etc/wireguard/$WG_IF.conf"
now=$(date +%s)

declare -A NAMES=()
while read -r pub name; do
  NAMES["$pub"]="$name"
done < <(awk '/^### Client /{n=$3} /^PublicKey/{ if (n != "") { print $3, n; n = "" } }' "$CONF")

human() { numfmt --to=iec --suffix=B "$1"; }

if ! wg show "$WG_IF" >/dev/null 2>&1; then
  echo "Interface $WG_IF is DOWN. Try: sudo systemctl status wg-quick@$WG_IF" >&2
  exit 1
fi

printf '%-12s %-14s %-22s %-16s %9s %9s\n' NAME TUNNEL_IP ENDPOINT LAST_HANDSHAKE RX TX
wg show "$WG_IF" dump | tail -n +2 |
  while IFS=$'\t' read -r pub _psk endpoint allowed hs rx tx _ka; do
    if [[ "$hs" -eq 0 ]]; then
      age="never"
    else
      age="$(( (now - hs) / 60 ))m $(( (now - hs) % 60 ))s ago"
    fi
    printf '%-12s %-14s %-22s %-16s %9s %9s\n' \
      "${NAMES[$pub]:-?}" "${allowed%%/*}" "$endpoint" "$age" "$(human "$rx")" "$(human "$tx")"
  done
