"""Healthchecks.io alert history, read-only.

The two checks from Part 6.2 of the guide ping Healthchecks.io from the server: `vpn up` every
5 min, `vpn traffic` hourly. When pings stop or say /fail, Healthchecks emails you. This module
shows the same picture in the panel: each check's status, its last ping, and its "flips" (every
up -> down and down -> up change; Healthchecks keeps the current month plus the two before it).

Why a **read-only** key (Project -> Settings -> API Access):
- It can only list checks, get one check, list flips and badges. It can't pause, delete or edit
  checks, can't read ping bodies, and never sees the ping URLs (Healthchecks leaves `ping_url`,
  `uuid` and `update_url` out of read-only answers and adds `unique_key` instead).
- The ping URLs are the real secrets: anyone with one can send fake "all good" pings and hide an
  outage. A read-write key would hand them out. So if an answer ever contains them, the key is not
  read-only: the panel refuses the data, stops calling and asks for the right key.

Network: HTTPS to healthchecks.io, about 3 requests every 5 minutes while the panel is open (their
limit is 100/minute). It works with the tunnel down too (it then goes out directly), which is
exactly when alert history is most interesting.
"""

from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any, Callable, Literal

BASE_URL = "https://healthchecks.io/api/v3"
KEYCHAIN_SERVICE = "vpnpanel-healthchecks"
SETUP_CMD = (f'security add-generic-password -U -s {KEYCHAIN_SERVICE} -a readonly '
             f'-l "vpnpanel: Healthchecks.io read-only API key" -w')
TIMEOUT_S = 8.0
MAX_RESPONSE = 1024 * 1024
# Fields only a read-write key gets. Seeing any of them = wrong key type (see module docstring).
RW_ONLY_FIELDS = ("ping_url", "uuid", "update_url", "pause_url", "resume_url", "channels")
_KEY_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")      # unique_key goes into a URL path: no "/", "..", "?"

State = Literal["unknown", "ok", "no-key", "auth", "rw-key", "unreachable", "error"]
LATCHING = frozenset({"no-key", "auth", "rw-key"})   # stop calling until retry()


class HcError(Exception):
    def __init__(self, kind: State, detail: str) -> None:
        super().__init__(detail)
        self.kind, self.detail = kind, detail


# -- parsers (pure, tested against real captures) -------------------------------------------------
def _epoch(iso: Any) -> float | None:
    if not isinstance(iso, str) or not iso:
        return None
    try:
        return datetime.fromisoformat(iso).timestamp()
    except ValueError:
        return None


def parse_checks(data: Any) -> list[dict[str, Any]]:
    """GET /checks/ -> one small dict per check. Raises HcError('rw-key') if the answer carries
    read-write-only fields: their values (ping URLs) are never parsed, kept or shown."""
    checks = data.get("checks") if isinstance(data, dict) else None
    if not isinstance(checks, list):
        raise HcError("error", "checks: unexpected answer")
    out = []
    for c in checks:
        if not isinstance(c, dict):
            continue
        if any(f in c for f in RW_ONLY_FIELDS):
            raise HcError("rw-key", "this API key is read-write (the answer contains ping URLs): "
                                    "replace it with the project's read-only key")
        key = c.get("unique_key")
        if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
            raise HcError("error", "checks: missing unique_key (is this a read-only key?)")
        out.append({
            "key": key,
            "name": str(c.get("name") or c.get("slug") or "?")[:80],
            "status": str(c.get("status") or "?"),          # new | up | grace | down | paused
            "last_ping": _epoch(c.get("last_ping")),
            "next_ping": _epoch(c.get("next_ping")),
            "period_s": c.get("timeout") if isinstance(c.get("timeout"), int) else None,   # simple checks
            "schedule": str(c["schedule"])[:40] if c.get("schedule") else None,             # cron checks
            "grace_s": c.get("grace") if isinstance(c.get("grace"), int) else None,
            "n_pings": c.get("n_pings") if isinstance(c.get("n_pings"), int) else None,
            "tags": str(c.get("tags") or "")[:80],
        })
    return out


def parse_flips(data: Any) -> list[tuple[float, bool]]:
    """GET /checks/<unique_key>/flips/ -> [(epoch, up)], oldest first. The API answers
    {"flips": [{"timestamp": ISO-8601, "up": 1|0}, ...]}, newest first (seen in the real capture,
    2026-12-26; an earlier guess of a bare array was wrong)."""
    items = data.get("flips") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise HcError("error", "flips: unexpected answer")
    flips = []
    for f in items:
        t = _epoch(f.get("timestamp")) if isinstance(f, dict) else None
        if t is not None and f.get("up") in (0, 1, True, False):
            flips.append((t, bool(f["up"])))
    return sorted(flips)


def outages(flips: list[tuple[float, bool]], now: float) -> list[dict[str, Any]]:
    """Down periods from the flips, newest first: {start, end (None = still down), seconds}.
    A flip to down starts one, the next flip to up ends it; repeated flips the same way are
    ignored (Healthchecks shouldn't send them, but don't trust it to)."""
    out: list[dict[str, Any]] = []
    start: float | None = None
    for t, up in flips:
        if not up and start is None:
            start = t
        elif up and start is not None:
            out.append({"start": start, "end": t, "seconds": round(t - start)})
            start = None
    if start is not None:
        out.append({"start": start, "end": None, "seconds": round(now - start)})
    return out[::-1]


def check_view(check: dict[str, Any], flips: list[tuple[float, bool]] | None, now: float) -> dict[str, Any]:
    """One check for the card: the check, its flips (for the timeline) and derived outages."""
    fl = flips or []
    outs = outages(fl, now)
    month = now - 30 * 86400
    return {**check,
            "flips": [[round(t), up] for t, up in fl[-200:]],
            "outages": outs[:8],
            "down_30d": sum(1 for o in outs if o["start"] >= month),
            "down_s_30d": sum(min(o["seconds"], round((o["end"] or now) - month)) for o in outs if (o["end"] or now) >= month),
            "history_from": fl[0][0] if fl else None}


# -- transport + guard ----------------------------------------------------------------------------
Transport = Callable[[str, str], tuple[int, bytes]]      # (path, api_key) -> (status, body)


class LiveTransport:
    """One HTTPS GET with the X-Api-Key header. ProxyHandler({}) ignores any system proxy, so the key
    only ever goes to healthchecks.io (TLS-verified with the default certificate store)."""

    def __init__(self, base_url: str = BASE_URL) -> None:
        self._base = base_url
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def __call__(self, path: str, key: str) -> tuple[int, bytes]:
        req = urllib.request.Request(self._base + path, headers={"X-Api-Key": key, "Accept": "application/json",
                                                                 "User-Agent": "vpnpanel"})
        try:
            with self._opener.open(req, timeout=TIMEOUT_S) as r:
                return r.status, r.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as e:
            try:
                return e.code, (e.read(512) if e.fp else b"")
            finally:
                e.close()
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise HcError("unreachable", f"healthchecks.io: {getattr(e, 'reason', e)}") from None


class Healthchecks:
    """Read-only client: two named calls, one at a time, and a latch. After a rejected key (401/403),
    a missing Keychain item or a read-write key it stops calling until retry()."""

    def __init__(self, transport: Transport, read_key: Callable[[], str | None]) -> None:
        self._transport, self._read_key = transport, read_key
        self._lock = threading.Lock()
        self.state: State = "unknown"
        self.detail = ""

    @property
    def blocked(self) -> bool:
        return self.state in LATCHING

    def retry(self) -> None:
        with self._lock:
            self.state, self.detail = "unknown", ""

    def _get(self, path: str) -> Any:
        with self._lock:
            if self.blocked:
                raise HcError(self.state, self.detail)
            key = self._read_key()                       # read per call, never kept on the object
            if not key:
                self.state, self.detail = "no-key", f"no Keychain item '{KEYCHAIN_SERVICE}'"
                raise HcError(self.state, self.detail)
            try:
                status, raw = self._transport(path, key)
            except HcError as e:
                self.state, self.detail = e.kind, e.detail
                raise
            finally:
                del key
            if status in (401, 403):
                self.state, self.detail = "auth", f"healthchecks.io rejected the API key (HTTP {status})"
                raise HcError(self.state, self.detail)
            if status != 200 or len(raw) > MAX_RESPONSE:
                self.state, self.detail = "error", f"healthchecks.io: HTTP {status}"
                raise HcError(self.state, self.detail)
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                self.state, self.detail = "error", "healthchecks.io: answer is not JSON"
                raise HcError(self.state, self.detail) from None
            self.state, self.detail = "ok", ""
            return data

    def fetch(self, now: float) -> list[dict[str, Any]]:
        """All checks with their flips: 1 + N requests (N = 2 checks today)."""
        try:
            checks = parse_checks(self._get("/checks/"))
            return [check_view(c, parse_flips(self._get(f"/checks/{c['key']}/flips/")), now) for c in checks]
        except HcError as e:
            with self._lock:                # parser errors too (rw-key latches; error backs off)
                self.state, self.detail = e.kind, e.detail
            raise
