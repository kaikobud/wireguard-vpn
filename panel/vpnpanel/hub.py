"""Collects live data and fans it out to every open tab over SSE.

Design choices:
- **Polls only while someone is watching.** The browser closes its EventSource when the tab is
  hidden (Page Visibility API), so "no subscribers" = "no polling" = zero load on the server.
- **Two paces.** A visible tab gets the full pace below. The menu-bar app holds a *lease* instead
  (renewed by each GET /api/glance) and gets the background pace from config.BG_*: a glance needs
  the health checks, not sparklines. A lease, not a subscription, because it ends by itself when the
  app stops asking: a crashed app can't leave the collector polling forever.
- **One collector, many tabs.** Two open tabs don't double the SSH calls.
- **Two loops.** The fast loop (2 s) only runs Mac-local commands (scutil, ping, netstat), so a
  slow or hanging SSH call (up to its timeout) can never freeze the live throughput/RTT.
- **Three server tiers on the slow loop**, each one agent call: `live` every 10 s, `status` every
  60 s, `slow` every 30 min (or now, via request_refresh). Measured server cost: ~5, ~160 and
  ~630 ms, so the steady state is well under 1% of the single vCPU.
- **Backoff.** No SSH while the tunnel is down; after a failed agent call wait 10, 20, 40 ... 120 s.
- **Healthchecks.io has its own loop too** (HTTPS, every 5 min), and it doesn't need the tunnel:
  alert history matters most when the link is down.
- **AdGuard Home has its own loop** (HTTP to 10.8.0.1, not SSH), so a 75 s agent call can't stall
  the pause countdown. After a login failure it stops completely until I press Retry (see adguard.py:
  5 failures lock the Mac out of AdGuard for 15 min).
"""

from __future__ import annotations

import json
import queue
import threading
import time
from collections import deque
from typing import Any, Callable

from . import adguard, config, healthchecks, monthly, parsers, serverfacts
from .serverfacts import Envelope
from .sources import Source

MIN_RATE_DT_S = 0.5   # shortest interval a throughput rate is computed over
HISTORY = 60          # points per sparkline: 60 x 2 s = the last 2 minutes
TIERS = ("live", "status", "slow")
INTERVAL = {"live": config.SLOW_INTERVAL_S, "status": config.STATUS_INTERVAL_S, "slow": config.SLOW_TIER_INTERVAL_S}

FULL, BACKGROUND = "full", "background"        # who is watching: a visible tab, or only the menu bar
TIER_INTERVAL = {FULL: INTERVAL,
                 BACKGROUND: {"live": config.BG_LIVE_S, "status": config.BG_STATUS_S, "slow": config.BG_SLOW_TIER_S}}
EXIT_IP_INTERVAL = {FULL: config.EXIT_IP_INTERVAL_S, BACKGROUND: config.BG_EXIT_IP_S}
LOOP_INTERVAL = {
    "fast": {FULL: config.FAST_INTERVAL_S, BACKGROUND: config.BG_FAST_S},
    "slow": {FULL: config.SLOW_INTERVAL_S, BACKGROUND: config.BG_SLOW_LOOP_S},
    "adguard": {FULL: config.AGH_INTERVAL_S, BACKGROUND: config.BG_AGH_S},
    "healthchecks": {FULL: config.HC_INTERVAL_S, BACKGROUND: config.HC_INTERVAL_S},
}


class Hub:
    def __init__(self, source: Source, clock: Callable[[], float] = time.time) -> None:
        self.source = source
        self.clock = clock
        self._lock = threading.Lock()
        self._cv = threading.Condition()
        self._wake = threading.Event()                  # set by request_refresh: skip the slow loop's sleep
        self._fast_wake = threading.Event()             # set when a tab appears: leave the background pace now
        self._subs: set[queue.Queue[str]] = set()
        self._bg_until = 0.0                            # menu-bar lease (clock time), see touch_background
        self._pace_logged: str | None = "unset"         # last pace written to the log
        # raw state (guarded by _lock)
        self._tunnel = parsers.TunnelStatus("Unknown", None, None)
        self._rtt: float | None = None
        self._rate: tuple[float, float] | None = None   # Mbit/s down, up
        self._prev_bytes: tuple[float, str, int, int] | None = None   # (t, iface, in, out)
        self._hist: dict[str, deque[float | None]] = {k: deque(maxlen=HISTORY) for k in ("rtt", "down", "up")}
        self._env: dict[str, Envelope | None] = {t: None for t in TIERS}
        self._views: dict[str, dict[str, Any] | None] = {t: None for t in TIERS}
        self._at: dict[str, float] = {t: 0.0 for t in TIERS}       # Mac time of the last good answer
        self._force: set[str] = set()                               # tiers to run on the next slow tick
        self._busy = False                                          # an agent call is in flight
        self._ssh_ok: bool | None = None
        self._ssh_err = ""
        self._ssh_fails = 0
        self._ssh_next = 0.0
        self._exit_ip: str | None = None
        self._exit_ip_at = 0.0
        self._age_version: str | None = None
        self._backups: list[tuple[str, float]] = []
        self._age_key = False
        self._files_read = False                          # backups + age key looked at at least once
        self._was_connected = False
        self._ready = False                              # True after the first fast tick
        # AdGuard Home (guarded by _lock)
        self._agh_wake = threading.Event()
        self._agh: dict[str, dict[str, Any] | None] = {"status": None, "stats": None, "filtering": None, "version": None}
        self._agh_at: dict[str, float] = {k: 0.0 for k in self._agh}
        self._agh_force: set[str] = set()
        self._agh_fails = 0
        self._agh_next = 0.0
        # Healthchecks.io (guarded by _lock)
        self._hc_wake = threading.Event()
        self._hc: list[dict[str, Any]] | None = None
        self._hc_at = 0.0
        self._hc_fails = 0
        self._hc_next = 0.0
        # Extra snapshot sections owned by other modules (the job runner): name -> provider.
        self.sections: dict[str, Callable[[], Any]] = {}

    # -- subscription -----------------------------------------------------------------------
    def subscribe(self) -> queue.Queue[str]:
        q: queue.Queue[str] = queue.Queue(maxsize=8)
        with self._cv:
            first_tab = not self._subs
            self._subs.add(q)
            self._cv.notify_all()
        if first_tab:
            # The loops may be sleeping a background interval (up to 60 s): cut that short so the
            # page gets 2-second data right away.
            for ev in (self._fast_wake, self._wake, self._agh_wake):
                ev.set()
        q.put_nowait(self.snapshot_json())          # render immediately, don't wait for a tick
        return q

    def unsubscribe(self, q: queue.Queue[str]) -> None:
        with self._cv:
            self._subs.discard(q)

    def touch_background(self) -> bool:
        """The menu-bar app is looking: keep collecting at the background pace for BG_LEASE_S more.
        Returns True if nobody was watching before (Mac just woke, app just started): the snapshot
        the caller gets now is from before the pause, so it should ask again in a moment."""
        with self._cv:
            resumed = self._watch_mode_locked() is None
            self._bg_until = self.clock() + config.BG_LEASE_S
            self._cv.notify_all()
            return resumed

    def watch_mode(self) -> str | None:
        """FULL if a tab is subscribed, BACKGROUND if only the menu-bar lease is valid, else None."""
        with self._cv:
            return self._watch_mode_locked()

    def _watch_mode_locked(self) -> str | None:
        if self._subs:
            return FULL
        return BACKGROUND if self.clock() < self._bg_until else None

    def _wait_for_subscribers(self) -> str:
        with self._cv:
            if self._watch_mode_locked() is None:
                self._note_pace(None)
            self._cv.wait_for(lambda: self._watch_mode_locked() is not None)
            mode = self._watch_mode_locked() or FULL
            self._note_pace(mode)
            return mode

    def _note_pace(self, mode: str | None) -> None:
        """One log line per change (called with _cv held), so the log shows when polling ran."""
        if mode != self._pace_logged:
            self._pace_logged = mode
            print(f"[hub] pace: {mode or 'idle (nobody watching, no polling)'}")

    def _publish(self) -> None:
        msg = self.snapshot_json()
        with self._cv:
            for q in list(self._subs):
                try:
                    q.put_nowait(msg)
                except queue.Full:                  # a stuck tab must not block the others
                    pass

    def start(self) -> None:
        for name, tick, wake in (("fast", self.tick_fast, self._fast_wake), ("slow", self.tick_slow, self._wake),
                                 ("adguard", self.tick_agh, self._agh_wake), ("healthchecks", self.tick_hc, self._hc_wake)):
            threading.Thread(target=self._loop, args=(tick, LOOP_INTERVAL[name], wake), daemon=True, name=name).start()

    def _loop(self, tick: Callable[[], None], intervals: dict[str, float], wake: threading.Event) -> None:
        while True:
            mode = self._wait_for_subscribers()
            wake.clear()                            # a wake that came in while idle is answered by this tick
            started = time.monotonic()
            try:
                tick()
            except Exception as e:                  # never let one bad parse kill the loop
                print(f"[hub] {tick.__name__} failed: {e!r}")
            self._publish()
            pause = max(0.2, intervals[mode] - (time.monotonic() - started))
            if wake.wait(pause):
                wake.clear()

    def _pace(self) -> str:
        """The current pace for interval maths; FULL when nobody watches (direct calls in tests)."""
        return self.watch_mode() or FULL

    def request_refresh(self) -> None:
        """Run the status and slow tiers on the next tick (the Refresh button / ⌘K). Read-only, so
        no confirmation; it also cancels an SSH backoff, because the user is asking to try now."""
        with self._lock:
            self._force |= {"status", "slow"}
            self._ssh_next = 0.0
        self._wake.set()

    def request_agh_refresh(self, parts: set[str] | None = None) -> None:
        """Fetch AdGuard data now (after a change, a Retry, or Refresh). Cancels a network backoff."""
        with self._lock:
            self._agh_force |= parts or {"status", "stats", "filtering", "version"}
            self._agh_next = 0.0
        self._agh_wake.set()

    def request_hc_refresh(self) -> None:
        """Fetch Healthchecks.io now (Retry, Refresh). Cancels a network backoff, not a latch."""
        with self._lock:
            self._hc_next = 0.0
        self._hc_wake.set()

    # -- collection ---------------------------------------------------------------------------
    def tick_fast(self) -> None:
        now = self.clock()
        tun = parsers.parse_scutil_status(self.source.run("tunnel_status").stdout)
        rtt = None
        rate: tuple[float, float] | None = None       # None = unknown (first sample, or after a pause)
        prev = self._prev_bytes
        if prev and now - prev[0] > 3 * LOOP_INTERVAL["fast"][self._pace()]:
            prev = None      # after a pause (hidden tab) a rate over the whole gap would be a stale average
        if tun.connected and tun.interface:
            rtt = parsers.parse_ping_ms(self.source.run("ping_server").stdout)
            b = parsers.parse_iface_bytes(self.source.run("iface_counters").stdout, tun.interface)
            if b and prev and prev[1] == tun.interface and now - prev[0] < MIN_RATE_DT_S:
                # Two ticks almost at once (a tab appeared and woke the loop): bytes over a few ms are
                # noise, not a rate. Keep the older sample and the last rate.
                rate = self._rate
            elif b:
                if prev and prev[1] == tun.interface and now > prev[0] and b[0] >= prev[2] and b[1] >= prev[3]:
                    dt = now - prev[0]
                    rate = ((b[0] - prev[2]) * 8 / dt / 1e6, (b[1] - prev[3]) * 8 / dt / 1e6)
                prev = (now, tun.interface, b[0], b[1])
        else:
            prev = None
            rate = (0.0, 0.0)                        # tunnel down: nothing flows, and we know it
        with self._lock:
            just_connected = tun.connected and not self._was_connected
            self._was_connected = tun.connected
            self._tunnel, self._rtt, self._rate, self._prev_bytes = tun, rtt, rate, prev
            self._ready = True
            self._hist["rtt"].append(round(rtt, 1) if rtt is not None else None)
            self._hist["down"].append(round(rate[0], 3) if rate else None)
            self._hist["up"].append(round(rate[1], 3) if rate else None)
            if just_connected:                       # re-check right away instead of waiting
                self._ssh_next = 0.0
                self._exit_ip_at = 0.0
                self._force |= {"status"}
                self._agh_next = 0.0
            if not tun.connected:
                self._ssh_ok = None                   # unknown, not "failed": we didn't try
        if just_connected:
            # Wake the slow loop now: at start-up it usually ran its first tick before this one
            # knew the tunnel was up, and would otherwise sleep 10 s with nothing to show.
            self._wake.set()
            self._agh_wake.set()

    def _due(self, now: float, pace: str = FULL) -> list[str]:
        iv = TIER_INTERVAL[pace]
        return [t for t in TIERS if t in self._force or self._env[t] is None or now - self._at[t] >= iv[t] - 1]

    def tick_slow(self) -> None:
        now = self.clock()
        backups, age_key = self.source.backups(), self.source.age_key_present()
        pace = self._pace()
        with self._lock:
            self._backups, self._age_key, self._files_read = backups, age_key, True
            connected = self._tunnel.connected
            do_ssh = connected and now >= self._ssh_next
            tiers = self._due(now, pace) if do_ssh else []
            do_ip = connected and now - self._exit_ip_at >= EXIT_IP_INTERVAL[pace]
            do_age = self._age_version is None or "slow" in tiers
        if do_age:
            r = self.source.run("age_version")
            with self._lock:
                self._age_version = r.stdout.strip() if r.ok else None
        for tier in tiers:
            with self._lock:
                self._busy = True
            self._publish()                           # show "refreshing…" while a slow call runs
            if not self._fetch(tier, now):
                break                                 # SSH failed: don't try the next tier now
        with self._lock:
            self._busy = False
        if do_ip:
            r = self.source.run("exit_ip")
            with self._lock:
                self._exit_ip = parsers.parse_ipv4(r.stdout) if r.ok else None
                self._exit_ip_at = now

    def _fetch(self, tier: str, now: float) -> bool:
        r = self.source.run(f"agent_{tier}")
        env: Envelope | None = None
        err = ""
        if r.ok:
            try:
                env = serverfacts.parse_envelope(r.stdout, tier)
            except ValueError as e:
                err = str(e)
        else:
            err = (r.stderr.strip().splitlines() or [f"exit {r.rc}"])[-1][:200]
        with self._lock:
            if env is None:
                self._ssh_fails += 1
                backoff = min(config.SSH_BACKOFF_MAX_S, config.SLOW_INTERVAL_S * 2 ** (self._ssh_fails - 1))
                self._ssh_ok, self._ssh_err, self._ssh_next = False, err, now + backoff
                return False
            self._ssh_ok, self._ssh_err, self._ssh_fails, self._ssh_next = True, "", 0, 0.0
            self._env[tier], self._at[tier] = env, now
            self._force.discard(tier)
            names = (self._env["status"].facts.get("wg_conf") or {}).get("names", {}) if self._env["status"] else {}
            if tier == "live":
                self._views["live"] = serverfacts.live_view(env, names)
            elif tier == "status":
                self._views["status"] = serverfacts.status_view(env, now)
                if self._env["live"]:                # names may have changed: relabel peers
                    self._views["live"] = serverfacts.live_view(self._env["live"], names)
            else:
                self._views["slow"] = serverfacts.slow_view(env)
        return True

    def tick_agh(self) -> None:
        """One AdGuard round: status + stats every tick, filtering and version when due."""
        now = self.clock()
        agh = self.source.adguard
        with self._lock:
            if not self._tunnel.connected or agh.blocked or now < self._agh_next:
                return
            due = {"status", "stats"} | {k for k, iv in (("filtering", config.AGH_FILTERING_S), ("version", config.AGH_VERSION_S))
                                         if k in self._agh_force or not self._agh_at[k] or now - self._agh_at[k] >= iv - 1}
        try:
            got: dict[str, dict[str, Any]] = {}
            for part in ("status", "stats", "filtering", "version"):
                if part not in due:
                    continue
                if part == "status":
                    got[part] = adguard.parse_status(agh.call("status"), self.clock())
                elif part == "stats":
                    got[part] = adguard.parse_stats(agh.call("stats"))
                elif part == "filtering":
                    got[part] = adguard.parse_filtering(agh.call("filtering"), now)
                else:
                    got[part] = adguard.parse_version(agh.call("version", body={"recheck_now": False}))
        except adguard.AghError as e:
            with self._lock:
                if e.kind not in adguard.LATCHING:          # network/server trouble: back off and retry
                    self._agh_fails += 1
                    self._agh_next = now + min(config.SSH_BACKOFF_MAX_S, config.AGH_INTERVAL_S * 2 ** (self._agh_fails - 1))
            return
        with self._lock:
            self._agh_fails, self._agh_next = 0, 0.0
            for part, view in got.items():
                self._agh[part], self._agh_at[part] = view, now
                self._agh_force.discard(part)

    def tick_hc(self) -> None:
        """One Healthchecks.io round: the checks and their flips. Latched states (no key, wrong key,
        read-write key) make no request at all until the user presses Retry."""
        now = self.clock()
        hc = self.source.healthchecks
        with self._lock:
            if hc.blocked or now < self._hc_next:
                return
        try:
            views = hc.fetch(now)
        except healthchecks.HcError as e:
            with self._lock:
                if e.kind not in healthchecks.LATCHING:
                    self._hc_fails += 1
                    self._hc_next = now + min(config.HC_BACKOFF_MAX_S, 60.0 * 2 ** (self._hc_fails - 1))
            return
        with self._lock:
            self._hc, self._hc_at, self._hc_fails, self._hc_next = views, now, 0, 0.0

    def _hc_view(self, now: float) -> dict[str, Any]:
        hc = self.source.healthchecks
        state = "pending" if hc.state == "unknown" else hc.state
        return {"state": state, "detail": hc.detail, "setup_cmd": healthchecks.SETUP_CMD,
                "checks": self._hc, "at": self._hc_at or None,
                "retry_in_s": max(0, round(self._hc_next - now)) if self._hc_fails else 0}

    def list_names(self) -> dict[int, str]:
        """Filter-list id -> name, for labelling query-log rules."""
        with self._lock:
            f = self._agh["filtering"]
        return {l["id"]: l["name"] for l in (f["lists"] + f["allowlists"])} if f else {}

    def _agh_view(self, now: float) -> dict[str, Any]:
        agh = self.source.adguard
        st, ver = self._agh["status"], self._agh["version"]
        state = agh.state
        if self._ready and not self._tunnel.connected:
            state = "tunnel-down"
        elif state == "unknown":
            state = "pending"
        upd = None
        if ver and ver["checked"] and ver["new_version"] and st and ver["new_version"] != st["version"]:
            upd = ver["new_version"]
        return {
            "state": state,
            "detail": agh.detail,
            "retry_in_s": max(0, round(self._agh_next - now)) if self._agh_fails else 0,
            "setup_cmd": adguard.SETUP_CMD,
            **{k: v for k, v in self._agh.items()},
            "update": upd,
            "at": {k: (v or None) for k, v in self._agh_at.items()},
        }

    # -- public view --------------------------------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        now = self.clock()
        watch = self.watch_mode()          # read before _lock: never hold both locks at once
        pace = watch or FULL
        with self._lock:
            t = self._tunnel
            newest = max(self._backups, key=lambda b: b[1]) if self._backups else None
            live = self._views["live"]
            peers = []
            for p in (live or {}).get("peers", []):
                peers.append({**p, "hs_age": parsers.handshake_age_s(p["hs_epoch"], now) if p["hs_epoch"] else None})
            epochs = [p["hs_epoch"] for p in peers]
            hs_epoch = max(epochs) if epochs and max(epochs) > 0 else None
            slow = self._views["slow"]
            # The script's verdict on reachability: the tunnel being down counts as "could not run".
            reachable = False if (self._ready and not t.connected) else self._ssh_ok
            lines = monthly.report(self._env["status"], self._env["slow"], reachable, monthly.MacFacts(
                mac_ip=self._exit_ip if t.connected else None, server_ip=slow["server_ip"] if slow else None,
                tunnel_up=t.connected or not self._ready, files_read=self._files_read,
                backups=list(self._backups), age_key=self._age_key, age_version=self._age_version, now=now))
            s: dict[str, Any] = {
                "mode": self.source.mode,
                "watch": watch,    # full / background / None: which pace the collector runs at
                "ready": self._ready,           # False = nothing measured yet; the page keeps its booting look
                "now": now,
                "tunnel": {"state": t.state, "connected": t.connected, "interface": t.interface,
                           "since": t.since.isoformat() if t.since else None},
                "rtt_ms": round(self._rtt, 1) if self._rtt is not None else None,
                "rate_mbps": {"down": round(self._rate[0], 3) if self._rate else None,
                              "up": round(self._rate[1], 3) if self._rate else None},
                "hist": {k: list(v) for k, v in self._hist.items()},
                "handshake": {"age_s": parsers.handshake_age_s(hs_epoch, now) if hs_epoch else None,
                              "never": bool(epochs) and max(epochs) == 0},
                "ssh": {"ok": self._ssh_ok, "error": self._ssh_err, "busy": self._busy,
                        "retry_in_s": max(0, round(self._ssh_next - now)) if self._ssh_ok is False else 0},
                "exit_ip": {"ip": self._exit_ip, "expected": slow["server_ip"] if slow and slow["server_ip"] else config.EXPECTED_EXIT_IP,
                            "checked_at": self._exit_ip_at or None},
                "backup": {"newest": newest[0] if newest else None,
                           "days": int((now - newest[1]) // 86400) if newest else None,
                           "count": len(self._backups)},
                "age_key": self._age_key,
                "age_version": self._age_version,
                "server": {
                    "live": {**live, "peers": peers} if live else None,
                    "status": self._views["status"],
                    "slow": slow,
                    "at": {k: (v or None) for k, v in self._at.items()},
                    "took_ms": {k: (e.took_ms if e else None) for k, e in self._env.items()},
                    "next": {k: (max(0, round(self._at[k] + TIER_INTERVAL[pace][k] - now)) if self._at[k] else None) for k in TIERS},
                },
                "header": monthly.header(self._env["status"]),
                "adguard": self._agh_view(now),
                "alerts": self._hc_view(now),
                "speedtest": self.source.speed.snapshot(),
                "config": {"tunnel": config.TUNNEL, "server_ip": config.SERVER_WG_IP, "ssh_host": config.SSH_HOST,
                           "public_ip": config.EXPECTED_EXIT_IP or (slow["server_ip"] if slow else None),
                           "here_label": config.HERE_LABEL, "server_label": config.SERVER_LABEL},
            }
        for name, provider in self.sections.items():
            s[name] = provider()
        s["checks"] = [l.as_dict() for l in lines]
        s["summary"] = {lv: sum(l.level == lv for l in lines) for lv in ("ok", "warn", "info", "pending")}
        return s

    def snapshot_json(self) -> str:
        return json.dumps(self.snapshot(), separators=(",", ":"))
