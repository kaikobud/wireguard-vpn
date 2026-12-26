"""Fixed facts about the setup. One place to change them, nothing secret lives here.

The defaults match the guide (tunnel `wg-vpn`, SSH alias `vpn`, server `10.8.0.1`). If yours differ,
put the few values that can change in `panel/settings.json` (git-ignored), for example:

    {"tunnel": "wg-vpn", "ssh_host": "vpn", "here_label": "Home", "server_label": "Frankfurt",
     "server_public_ip": "203.0.113.10"}

Why a JSON file and not environment variables: run.sh starts Python with -E (ignore PYTHON* env vars),
and a file next to the code is easy to inspect. Every value is validated here, at start-up: the
tunnel name and SSH alias become command-line arguments, so a value starting with "-" could smuggle
an option into `ssh` or `scutil`. A bad file stops the panel with a clear message instead.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

PANEL_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = PANEL_DIR / "static"
RUN_DIR = PANEL_DIR / ".run"          # ssh control socket lives here (mode 700)

HOST = "127.0.0.1"                    # never 0.0.0.0: the panel is root on the server
DEFAULT_PORT = 8765

SETTINGS_FILE = PANEL_DIR / "settings.json"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")   # no leading "-", no spaces, no shell characters
_LABEL = re.compile(r"[^\x00-\x1f<>&]{1,24}")


class SettingsError(ValueError):
    pass


def load_settings(path: Path = SETTINGS_FILE) -> dict[str, Any]:
    """Read panel/settings.json if it exists; unknown keys and bad values are errors, not ignored,
    so a typo doesn't silently leave a default in place."""
    out: dict[str, Any] = {"tunnel": "wg-vpn", "ssh_host": "vpn", "here_label": "Mac",
                           "server_label": "VPN server", "server_public_ip": None}
    if not path.exists():
        return out
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise SettingsError(f"{path.name}: {e}") from None
    if not isinstance(data, dict):
        raise SettingsError(f"{path.name}: expected a JSON object")
    for k, v in data.items():
        if k not in out:
            raise SettingsError(f"{path.name}: unknown key {k!r} (allowed: {', '.join(out)})")
        if k in ("tunnel", "ssh_host"):
            if not isinstance(v, str) or not _NAME.fullmatch(v):
                raise SettingsError(f"{path.name}: {k} must be a plain name like {out[k]!r} (letters, digits, . _ -; "
                                    "not starting with -)")
        elif k in ("here_label", "server_label"):
            if not isinstance(v, str) or not _LABEL.fullmatch(v.strip()):
                raise SettingsError(f"{path.name}: {k} must be 1-24 characters of text")
            v = v.strip()
        elif v is not None:
            try:
                v = str(ipaddress.IPv4Address(v))
            except (ipaddress.AddressValueError, ValueError):
                raise SettingsError(f"{path.name}: server_public_ip must be an IPv4 address or null") from None
        out[k] = v
    return out


try:
    _S = load_settings()
except SettingsError as e:          # one clear line instead of a traceback; run.sh exits with it
    raise SystemExit(f"vpnpanel: {e}") from None
SSH_HOST: str = _S["ssh_host"]        # alias from ~/.ssh/config, works only through the tunnel (Part 5.2)
TUNNEL: str = _S["tunnel"]            # macOS network service name of the WireGuard tunnel (= its name in the app)
HERE_LABEL: str = _S["here_label"]    # the two ends of the hero's link: labels only
SERVER_LABEL: str = _S["server_label"]
SERVER_WG_IP = "10.8.0.1"
EXPECTED_EXIT_IP: str | None = _S["server_public_ip"]   # only a label; the exit-IP check compares with
                                      # the server's own `curl ifconfig.me` (slow tier), like monthly-check.sh

BACKUP_DIR = Path.home() / "vpn-backups"
BACKUP_GLOB = "wg-backup-*.age"
# What backup.sh names its files. The panel deletes only names that match this exactly (no "/", no "..").
BACKUP_NAME = re.compile(r"wg-backup-\d{8}-\d{6}\.tar\.gz\.age")   # use with fullmatch(): `$` would also accept a trailing "\n"
BACKUP_MAX_DAYS = 35                  # same threshold as monthly-check.sh
AGE_KEY = Path.home() / ".config/age/vpn-backup.key"

# Handshake freshness. With traffic flowing, WireGuard re-handshakes every 120 s (REKEY_AFTER_TIME)
# and refuses a session older than 180 s (REJECT_AFTER_TIME). The Mac is a full tunnel, so there is
# always some traffic: > 180 s means trouble, > 300 s means the link is effectively dead.
HANDSHAKE_OK_S = 180
HANDSHAKE_WARN_S = 300

# Polling budget (only while at least one browser tab is visible and subscribed).
FAST_INTERVAL_S = 2.0                 # tunnel state, RTT, throughput: all Mac-local, zero server cost
SLOW_INTERVAL_S = 10.0                # agent `live` (handshakes, transfer, load): ~5 ms on the server
STATUS_INTERVAL_S = 60.0              # agent `status`: ~160 ms of server time (fail2ban-client is ~100 of it)
SLOW_TIER_INTERVAL_S = 1800.0         # agent `slow`: apt list (~560 ms), journal, GitHub, ifconfig.me, and two
                                      # test queries through AdGuard Home (each one shows up in its stats,
                                      # so not every minute); the Refresh action runs it now
EXIT_IP_INTERVAL_S = 300.0            # an outside service: be polite
# AdGuard Home API (Part 8), Mac -> http://10.8.0.1 through the tunnel. Each call is well under 1 ms
# inside AdGuard (measured: 401 answers in 0.3-0.6 ms); the cost is the ~90 ms round trip.
AGH_INTERVAL_S = 10.0                 # status (protection, pause countdown) + stats
AGH_FILTERING_S = 300.0               # filter lists + user rules (also right after a change)
AGH_VERSION_S = 1800.0                # AdGuard's own cached update check
SSH_BACKOFF_MAX_S = 120.0
# Healthchecks.io (Part 6.2): 1 + 2 HTTPS requests per round (their limit: 100/min). The checks ping
# every 5 min / hourly, so polling faster would show nothing new.
HC_INTERVAL_S = 300.0
HC_BACKOFF_MAX_S = 1800.0

# Background pace (menu-bar app, no visible tab). The menu bar answers one question, "is it all
# right?", so it needs the tunnel state and the health checks, not 2-second sparklines. Each
# GET /api/glance renews a lease; when the app stops asking (quit, crash, Mac asleep) polling stops.
BG_LEASE_S = 45.0                     # the app asks every 10 s: 4 missed polls before we give up
BG_FAST_S = 10.0                      # scutil + ping + netstat: Mac-local, ping is one ICMP to 10.8.0.1
BG_SLOW_LOOP_S = 60.0
BG_LIVE_S = 60.0                      # agent `live` (~5 ms): handshake age
BG_STATUS_S = 300.0                   # agent `status` (~160 ms on a 1-vCPU VPS): 0.05% of the CPU averaged
BG_AGH_S = 60.0                       # AdGuard status + stats: shows a pause and the blocked share
BG_SLOW_TIER_S = 10800.0              # agent `slow` every 3 h: its two test queries land in AdGuard's stats,
                                      # and the app may run all day (48 runs/day would skew blocked %)
BG_EXIT_IP_S = 1800.0                 # ifconfig.me: an outside service, and a glance doesn't need it often
