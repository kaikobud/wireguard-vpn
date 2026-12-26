"""Speed test: macOS `networkQuality -c`, parsed, plus a small history of past runs.

What networkQuality measures (Apple's tool, the IETF "responsiveness" draft):
- **Capacity**: download and upload throughput with many parallel HTTP/2 flows (9 down / 16 up in
  the first real run) to Apple's edge nearest the *server* (`test_endpoint`), because the test goes through the tunnel.
  Many flows fill the pipe even over a long round trip, where one TCP flow ramps up slowly.
- **Idle latency** (`base_rtt`): round trips on an empty link, mostly the leg from you to the server.
- **Responsiveness** (RPM, round trips per minute) **under working conditions**: round trips
  measured *while* the link is saturated, blended from two kinds of probes:
  - *foreign*: fresh connections next to the load (TCP handshake, TLS, an HTTP/2 request). They
    only wait in queues **on the path** (Wi-Fi, router, ISP, the tunnel). If these grow a lot, that's
    bufferbloat in the classic sense.
  - *self*: requests sent **on the loaded connections themselves**. They also wait behind the bulk
    data already sitting in those connections' own buffers (the sender's socket buffer, HTTP/2
    streams). An app that downloads and talks on one connection feels this.
  60 000 / RPM is one blended "latency under load" number, so the card also shows the two medians
  separately: a real run on the reference setup (about 90 ms to the server) had foreign TCP 88 ms (idle 87) but self 766 ms, i.e. the path
  barely queued and the low RPM came from inside the loaded connections (plus some tail spikes).

Through the full tunnel this measures Mac -> Wi-Fi -> ISP -> server -> Apple, i.e. what your
browsing really gets, not the raw ISP line. A run stops once its numbers settle: measured 141 MB in
19 s and 239 MB in 33 s. The server's eth0 carries it twice (in and out), so ~0.03-0.05% of a 1 TB
month.
"""

from __future__ import annotations

import json
import os
import statistics
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import config

HISTORY_FILE = config.PANEL_DIR / "speedtests.jsonl"     # numbers only, mode 600, gitignored
KEEP = 50


@dataclass(frozen=True)
class SpeedResult:
    at: float                   # epoch of the end of the run (Mac clock)
    down_mbps: float
    up_mbps: float
    idle_ms: float              # base_rtt
    rpm: float                  # responsiveness under load
    loaded_ms: float            # 60000 / rpm
    bytes_used: int             # down + up, as networkQuality counted them
    seconds: float              # duration of the load phase
    interface: str              # utunN = through the tunnel
    endpoint: str               # Apple's edge host the test ran against
    # Breakdown (medians, ms). None when the run didn't report them (e.g. -s uses other field
    # names) or for history lines written before these fields existed.
    idle_tcp_ms: float | None = None      # il_tcp_handshake_443: a TCP handshake on the idle link
    path_ms: float | None = None          # lud_foreign_tcp_handshake_443: a fresh connection under load
    path_p90_ms: float | None = None      # ... its 90th percentile: the spikes
    self_ms: float | None = None          # lud_self_h2_req_resp: a request on a loaded connection


class SpeedTestError(ValueError):
    pass


def _num(d: dict[str, Any], key: str) -> float:
    v = d.get(key)
    if not isinstance(v, (int, float)) or isinstance(v, bool) or v < 0:
        raise SpeedTestError(f"networkQuality: missing or bad '{key}'")
    return float(v)


def _median(d: dict[str, Any], key: str, q: float = 0.5) -> float | None:
    v = d.get(key)
    if not isinstance(v, list):
        return None
    nums = sorted(x for x in v if isinstance(x, (int, float)) and not isinstance(x, bool) and x >= 0)
    if not nums:
        return None
    if q == 0.5:
        return round(statistics.median(nums), 0)
    return round(nums[min(len(nums) - 1, int(len(nums) * q))], 0)


def parse_networkquality(text: str, at: float) -> SpeedResult:
    """`networkQuality -c` JSON -> SpeedResult. Raises SpeedTestError with the tool's own error
    domain/code if it couldn't finish (the man page's error_code / error_domain fields)."""
    try:
        d = json.loads(text)
    except json.JSONDecodeError:
        raise SpeedTestError("networkQuality printed no JSON (did it finish?)") from None
    if not isinstance(d, dict):
        raise SpeedTestError("networkQuality: JSON is not an object")
    if "error_code" in d or "error_domain" in d:
        raise SpeedTestError(f"networkQuality failed: {d.get('error_domain', '?')} {d.get('error_code', '?')}")
    rpm = _num(d, "responsiveness")
    return SpeedResult(
        at=at,
        down_mbps=round(_num(d, "dl_throughput") / 1e6, 2),
        up_mbps=round(_num(d, "ul_throughput") / 1e6, 2),
        idle_ms=round(_num(d, "base_rtt"), 1),
        rpm=round(rpm, 1),
        loaded_ms=round(60_000 / rpm, 0) if rpm > 0 else 0.0,
        bytes_used=int(d.get("dl_bytes_transferred") or 0) + int(d.get("ul_bytes_transferred") or 0),
        seconds=round(float(d.get("dl_phase_duration") or d.get("ul_phase_duration") or 0), 1),
        interface=str(d.get("interface_name") or "?")[:16],
        endpoint=str(d.get("test_endpoint") or "?")[:80],
        idle_tcp_ms=_median(d, "il_tcp_handshake_443"),
        path_ms=_median(d, "lud_foreign_tcp_handshake_443"),
        path_p90_ms=_median(d, "lud_foreign_tcp_handshake_443", 0.9),
        self_ms=_median(d, "lud_self_h2_req_resp"),
    )


class SpeedHistory:
    """The last KEEP results. Live mode keeps them in HISTORY_FILE (one JSON object per line), so the
    card has a trend across panel restarts; demo mode only in memory (path=None)."""

    def __init__(self, path: Path | None = HISTORY_FILE) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._runs: list[SpeedResult] = []
        if path and path.is_file():
            for line in path.read_text().splitlines():
                try:
                    self._runs.append(SpeedResult(**json.loads(line)))
                except (TypeError, ValueError):
                    continue                    # a hand-edited or old-format line: skip, don't crash
            self._runs = self._runs[-KEEP:]

    def add(self, r: SpeedResult) -> None:
        with self._lock:
            self._runs = (self._runs + [r])[-KEEP:]
            if self._path:
                tmp = self._path.with_suffix(".tmp")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.writelines(json.dumps(asdict(x)) + "\n" for x in self._runs)
                os.replace(tmp, self._path)     # atomic: a crash never leaves half a file

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            runs = list(self._runs)
        return {"last": asdict(runs[-1]) if runs else None, "runs": [asdict(r) for r in runs[-20:]]}
