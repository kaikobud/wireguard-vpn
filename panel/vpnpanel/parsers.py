"""Pure functions: command output text -> small typed values. No I/O, so every one is unit-tested
against fixtures captured from the real Mac and server (tests/fixtures/)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class TunnelStatus:
    state: str                  # "Connected", "Disconnected", "Connecting", ... (first line of scutil)
    interface: str | None       # e.g. "utun6" while connected
    since: datetime | None      # local time of the last state change

    @property
    def connected(self) -> bool:
        return self.state == "Connected"


_IFACE_RE = re.compile(r"^\s*InterfaceName : (utun\d+)\s*$", re.M)
_SINCE_RE = re.compile(r"^\s*LastStatusChangeTime : (\d\d/\d\d/\d{4} \d\d:\d\d:\d\d)\s*$", re.M)


def parse_scutil_status(text: str) -> TunnelStatus:
    """`scutil --nc status <service>`: state on line 1, then a plist-ish dump we pick two keys from."""
    lines = text.strip().splitlines()
    state = lines[0].strip() if lines else "Unknown"
    m_if = _IFACE_RE.search(text)
    m_since = _SINCE_RE.search(text)
    since = datetime.strptime(m_since.group(1), "%m/%d/%Y %H:%M:%S") if m_since else None
    return TunnelStatus(state, m_if.group(1) if m_if else None, since)


_PING_RE = re.compile(r"\btime=([\d.]+) ms\b")


def parse_ping_ms(text: str) -> float | None:
    """macOS `ping -c 1`: the reply line carries `time=81.765 ms`; no reply line means loss."""
    m = _PING_RE.search(text)
    return float(m.group(1)) if m else None


def parse_iface_bytes(text: str, iface: str) -> tuple[int, int] | None:
    """`netstat -i -b -n`: the `<Link#N>` row of `iface` holds the interface's byte counters.

    The Address column is empty for utun links, so count fields from the right:
    ... Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll.
    """
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 9 and f[0] == iface and f[2].startswith("<Link#"):
            try:
                return int(f[-5]), int(f[-2])
            except ValueError:
                return None
    return None


def parse_latest_handshakes(text: str) -> list[tuple[str, int]]:
    """`wg show wg0 latest-handshakes`: `<pubkey>\\t<unix seconds>` per peer; 0 = never."""
    out = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1].strip().isdigit():
            out.append((parts[0].strip(), int(parts[1])))
    return out


def handshake_age_s(epoch: int, now: float) -> int | None:
    """Seconds since the handshake, None if the peer never completed one."""
    return None if epoch == 0 else max(0, int(now - epoch))


def parse_ipv4(text: str) -> str | None:
    """`curl -4 -s https://ifconfig.me` prints the bare address. Validate it before showing it."""
    try:
        return str(ipaddress.IPv4Address(text.strip()))
    except ValueError:
        return None
