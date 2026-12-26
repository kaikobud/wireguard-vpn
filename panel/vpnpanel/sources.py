"""Where data comes from: the real Mac + server, or demo fixtures.

Demo mode is a fake *runner*, not fake parsed data: it returns the same text the real commands
print (the captured fixtures, with numbers varied), so the whole parse -> health -> UI pipeline
runs in demo exactly as it does live. No SSH, no network.
"""

from __future__ import annotations

import json
import os
import random
import re
import stat
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Protocol

from . import config
from . import healthchecks as hcmod
from .adguard import AdGuard, AghError, LiveTransport, block_rule, allow_rule
from .commands import STOPPED, CommandResult, LocalRunner, OnLine
from .healthchecks import Healthchecks, HcError
from .speedtest import SpeedHistory, SpeedResult, parse_networkquality

FIXTURES = config.PANEL_DIR / "tests" / "fixtures"



DEMO_EXIT_IP = "203.0.113.10"     # documentation range (RFC 5737); the demo fixtures use it as the server's IP

class Source(Protocol):
    mode: str
    adguard: AdGuard                                    # AdGuard Home API
    healthchecks: Healthchecks                          # Healthchecks.io, read-only
    speed: SpeedHistory                                 # speed test results
    def run(self, name: str) -> CommandResult: ...
    def stream(self, name: str, on_line: OnLine, cancel: threading.Event | None = None) -> int: ...   # jobs
    def backups(self) -> list[tuple[str, float]]: ...   # (file name, mtime)
    def backup_size(self, name: str) -> int | None: ...
    def delete_backup(self, name: str) -> None: ...
    def age_key_present(self) -> bool: ...
    def close(self) -> None: ...


def backup_path(name: str):
    """The only way a backup file name becomes a path: it must match backup.sh's naming exactly, so
    "../x", "a/b" or any other file can never be stat'ed or deleted through the panel."""
    if not isinstance(name, str) or not config.BACKUP_NAME.fullmatch(name):
        raise ValueError(f"not a backup file name: {name!r}")
    return config.BACKUP_DIR / name


class LiveSource:
    mode = "live"

    def __init__(self) -> None:
        self._runner = LocalRunner()
        self._agh_transport = LiveTransport(self._runner.run)
        self.adguard = AdGuard(self._agh_transport, forget=self._agh_transport.forget)
        self.healthchecks = Healthchecks(hcmod.LiveTransport(), self._hc_key)
        self.speed = SpeedHistory()

    def _hc_key(self) -> str | None:
        """The read-only API key, straight from the Keychain for each request; never stored."""
        r = self._runner.run("keychain_hc_key")
        key = r.stdout.rstrip("\n") if r.ok else ""
        return key or None

    def run(self, name: str) -> CommandResult:
        return self._runner.run(name)

    def stream(self, name: str, on_line: OnLine, cancel: threading.Event | None = None) -> int:
        return self._runner.stream(name, on_line, cancel)

    def backups(self) -> list[tuple[str, float]]:
        files = config.BACKUP_DIR.glob(config.BACKUP_GLOB)
        return [(p.name, p.stat().st_mtime) for p in files if p.is_file()]

    def backup_size(self, name: str) -> int | None:
        try:
            st = os.lstat(backup_path(name))
        except FileNotFoundError:
            return None
        return st.st_size if stat.S_ISREG(st.st_mode) else None

    def delete_backup(self, name: str) -> None:
        path = backup_path(name)
        st = os.lstat(path)                         # lstat: a symlink is refused, not followed
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{name} is not a regular file")
        path.unlink()

    def age_key_present(self) -> bool:
        return config.AGE_KEY.is_file()

    def close(self) -> None:
        self._agh_transport.logout()           # end the AdGuard session before the SSH master
        self._runner.close()


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text()


class DemoSource:
    """Plays back fixtures. `tunnel_up` can be flipped from the UI to show the designed down state."""

    mode = "demo"

    def __init__(self, seed: int | None = None, clock: Callable[[], float] = time.time) -> None:
        self._rng = random.Random(seed)
        self._clock = clock
        self.tunnel_up = True
        self._t0 = clock()
        self._ib, self._ob = 76_602_413, 64_708_075
        self._down = 6.0        # Mbit/s, random walk with occasional bursts
        self._up = 0.9
        self._hs_epoch = int(clock()) - 38
        self.warnings = False   # demo toggle: reboot pending, updates, a failed unit, a newer AdGuard Home
        self._srv_rx, self._srv_tx = 88_463_208, 191_861_952
        self.adguard = AdGuard(FakeAdGuard(self, clock), clock=clock)
        self.healthchecks = Healthchecks(FakeHealthchecks(clock), lambda: "demo-read-only-key")
        self.speed = SpeedHistory(None)
        self._seed_speed_history()
        self._load_until = 0.0                 # a demo speed test makes the hero's throughput jump
        # jobs: the demo server can be upgraded and rebooted, coherently with `warnings`
        self.stream_delay = 0.06               # seconds between streamed lines (tests set 0)
        self.reboot_down_s = 22.0              # the real one took ~53 s; shorter in the demo
        self._backups = [("wg-backup-20261226-022350.tar.gz.age", self._t0 - 10 * 3600)]
        self._upgraded = False                 # the pending updates were installed
        self._rebooted = False                 # ... and the reboot they asked for happened
        self._boot_id = str(uuid.UUID(int=self._rng.getrandbits(128)))
        self._boot_at = self._t0 - 40612
        self._outage: tuple[float, float] | None = None

    def _seed_speed_history(self) -> None:
        """A week of plausible past runs around the real capture, so the trend isn't empty."""
        base = parse_networkquality(_fixture("networkquality.json"), 0)
        for i in range(6, 0, -1):
            f = self._rng.uniform(0.8, 1.1)
            rpm = base.rpm * self._rng.uniform(0.7, 1.6)
            self.speed.add(SpeedResult(**{**base.__dict__, "at": self._t0 - i * 86400 - self._rng.uniform(0, 7200),
                                          "down_mbps": round(base.down_mbps * f, 2), "up_mbps": round(base.up_mbps * self._rng.uniform(0.8, 1.1), 2),
                                          "rpm": round(rpm, 1), "loaded_ms": round(60000 / rpm),
                                          "idle_ms": round(base.idle_ms + self._rng.uniform(-6, 8), 1)}))

    def server_down(self) -> bool:
        """True while the demo server is rebooting: ping and SSH fail, like the real thing."""
        if self._outage and self._outage[0] <= self._clock() < self._outage[1]:
            return True
        return False

    def toggle_warnings(self) -> None:
        self.warnings = not self.warnings
        self._upgraded = self._rebooted = False

    # -- commands -----------------------------------------------------------------------------
    def run(self, name: str) -> CommandResult:
        fn = getattr(self, f"_cmd_{name}", None)
        if fn is None:
            raise KeyError(f"demo has no fixture for command: {name}")
        rc, out = fn()
        return CommandResult(name, rc, out, "", 0.01)

    def _cmd_tunnel_status(self) -> tuple[int, str]:
        if self.tunnel_up:
            return 0, _fixture("scutil_connected.txt")
        return 0, _fixture("scutil_disconnected.txt")

    def _cmd_tunnel_start(self) -> tuple[int, str]:
        self.tunnel_up = True
        self._hs_epoch = int(self._clock()) - 1
        return 0, ""

    def _cmd_ping_server(self) -> tuple[int, str]:
        if not self.tunnel_up or self.server_down():
            return 2, _fixture("ping_tunnel_down.txt")
        jitter = self._rng.uniform(-1.2, 2.4) + (self._rng.uniform(4, 14) if self._down > 15 else 0)
        rtt = 81.4 + jitter
        return 0, re.sub(r"time=[\d.]+ ms", f"time={rtt:.3f} ms", _fixture("ping_ok.txt"))

    def _cmd_iface_counters(self) -> tuple[int, str]:
        text = _fixture("netstat_ibn.txt")
        if not self.tunnel_up:   # interface gone while disconnected
            return 0, "\n".join(l for l in text.splitlines() if not l.startswith("utun6 "))
        burst = self._rng.uniform(8, 22) if self._rng.random() < 0.07 else 0.0
        self._down = min(29.0, max(0.05, self._down * 0.7 + self._rng.uniform(1, 8) * 0.3 + burst))
        self._up = min(25.0, max(0.02, self._up * 0.7 + self._rng.uniform(0.2, 1.8) * 0.3))
        if self._clock() < self._load_until:                       # speed test running: link full
            self._down, self._up = self._rng.uniform(27, 31), self._rng.uniform(30, 34)
        dt = config.FAST_INTERVAL_S
        self._ib += int(self._down * 1e6 / 8 * dt)
        self._ob += int(self._up * 1e6 / 8 * dt)

        def bump(m: re.Match[str]) -> str:
            f = m.group(0).split()
            f[-5], f[-2] = str(self._ib), str(self._ob)
            return f"{f[0]:<10} {f[1]:<5} {f[2]:<13} {'':<18} {f[-7]:>8} {f[-6]:>5} {f[-5]:>10} {f[-4]:>8} {f[-3]:>5} {f[-2]:>10} {f[-1]:>5}"
        return 0, re.sub(r"^utun6\s+\d+\s+<Link#\d+>.*$", bump, text, count=1, flags=re.M)

    def _cmd_exit_ip(self) -> tuple[int, str]:
        return 0, DEMO_EXIT_IP

    def _cmd_age_version(self) -> tuple[int, str]:
        return 0, "v1.4.0\n"

    # -- the server agent: real captured JSON, with clocks and counters moved to "now" ------------
    def _agent(self, tier: str) -> dict[str, Any]:
        d = json.loads(_fixture(f"agent_{tier}.json"))
        d["host_now"] = self._clock()
        return d

    def _cmd_agent_live(self) -> tuple[int, str]:
        if not self.tunnel_up or self.server_down():
            return 255, ""
        d = self._agent("live")
        f = d["facts"]
        key = f["wg_handshakes"]["out"].split("\t")[0]
        now = int(self._clock())
        if now - self._hs_epoch >= 120:
            self._hs_epoch = now - self._rng.randint(0, 3)
        # The server receives what the Mac uploads and sends what it downloads.
        self._srv_rx += int(self._up * 1e6 / 8 * config.SLOW_INTERVAL_S)
        self._srv_tx += int(self._down * 1e6 / 8 * config.SLOW_INTERVAL_S)
        f["wg_handshakes"]["out"] = f"{key}\t{self._hs_epoch}\n"
        f["wg_transfer"]["out"] = f"{key}\t{self._srv_rx}\t{self._srv_tx}\n"
        f["loadavg"] = f"{self._rng.uniform(0, .08):.2f} {self._rng.uniform(0, .05):.2f} 0.00 1/137 7571\n"
        f["meminfo"] = re.sub(r"MemAvailable:\s+\d+", f"MemAvailable:     {self._rng.randint(590_000, 612_000)}", f["meminfo"])
        f["uptime"] = f"{40612 + now - int(self._t0)}.58 40423.90\n"
        return 0, json.dumps(d)

    def _cmd_agent_status(self) -> tuple[int, str]:
        if not self.tunnel_up or self.server_down():
            return 255, ""
        d = self._agent("status")
        f = d["facts"]
        f["vnstat_m"]["out"], f["vnstat_d"]["out"] = self._vnstat()
        shift = self._clock() - json.loads(_fixture("agent_status.json"))["host_now"]

        def move(m: re.Match[str]) -> str:
            t = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp() + shift
            return datetime.fromtimestamp(t, timezone.utc).strftime("%a %Y-%m-%d %H:%M:%S UTC")
        f["units"]["out"] = re.sub(r"\w{3} (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC", move, f["units"]["out"])
        if self.warnings and not self._rebooted:
            # A new kernel waits for a reboot (before and after the upgrade: the demo's story is that
            # unattended-upgrades already installed it); a failed unit doesn't survive a reboot.
            f["reboot_required"] = True
            f["reboot_pkgs"] = "linux-image-6.8.0-170-generic\nlinux-base\n"
            f["boot_kernels"] = [*f["boot_kernels"], "6.8.0-170-generic"]
            f["failed"]["out"] = "iperf3-lab.service loaded failed failed iperf3 lab\n"
        if self._rebooted:
            f["uname_r"] = "6.8.0-170-generic" if self.warnings else f["uname_r"]
            f["boot_kernels"] = sorted(set(f["boot_kernels"]) | ({"6.8.0-170-generic"} if self.warnings else set()))
        return 0, json.dumps(d)

    def _cmd_agent_slow(self) -> tuple[int, str]:
        if not self.tunnel_up or self.server_down():
            return 255, ""
        d = self._agent("slow")
        f = d["facts"]
        now = self._clock()
        f["uu_last"] = datetime.fromtimestamp(now - 2 * 3600, timezone.utc).strftime("%Y-%m-%d %H:%M:%S,357 INFO Starting unattended upgrades script")
        f["apt_lists_stamp"] = now - 3 * 3600
        if self.warnings and not self._upgraded:
            f["apt_upgradable"]["out"] = (
                "Listing...\n"
                "openssh-server/noble-security 1:9.6p1-3ubuntu13.15 amd64 [upgradable from: 1:9.6p1-3ubuntu13.14]\n"
                "systemd/noble-updates 255.4-1ubuntu8.12 amd64 [upgradable from: 255.4-1ubuntu8.11]\n"
                "wireguard-tools/noble-updates 1.0.20210914-1ubuntu4.1 amd64 [upgradable from: 1.0.20210914-1ubuntu4]\n")
        if self.warnings:
            f["agh_latest"]["out"] = "https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4"
        return 0, json.dumps(d)

    def _vnstat(self) -> tuple[str, str]:
        """vnStat JSON for *this* month (the fixture's server was 1 day old): a plausible day-by-day
        history up to today, seeded so it doesn't change between calls."""
        now = datetime.fromtimestamp(self._clock(), timezone.utc)
        rng = random.Random(now.year * 100 + now.month)
        days = []
        for day in range(1, now.day + 1):
            scale = now.hour / 24 if day == now.day else 1.0
            rx, tx = int(rng.uniform(0.6e9, 2.4e9) * scale), int(rng.uniform(0.7e9, 2.6e9) * scale)
            days.append({"date": {"year": now.year, "month": now.month, "day": day}, "rx": rx, "tx": tx})
        created = {"timestamp": int(datetime(now.year, now.month, 1, tzinfo=timezone.utc).timestamp()) - 40 * 86400}

        def doc(traffic: dict[str, Any]) -> str:
            return json.dumps({"vnstatversion": "2.12", "jsonversion": "2", "interfaces": [
                {"name": "eth0", "created": created, "traffic": traffic},
                {"name": "wg0", "created": created, "traffic": {k: [{**r, "rx": r["rx"] // 2, "tx": r["tx"] // 2} for r in v]
                                                               for k, v in traffic.items()}}]})
        month = {"date": {"year": now.year, "month": now.month}, "rx": sum(d["rx"] for d in days), "tx": sum(d["tx"] for d in days)}
        return doc({"month": [month]}), doc({"day": days})

    # -- jobs: short commands -------------------------------------------------------------------
    def _cmd_boot_id(self) -> tuple[int, str]:
        if not self.tunnel_up or self.server_down():
            return 255, ""
        if self._outage and self._clock() >= self._outage[1] and not self._rebooted:
            self._rebooted = True                                  # first answer after the reboot
            self._boot_id = str(uuid.UUID(int=self._rng.getrandbits(128)))
            self._boot_at = self._outage[1] - 8
        boot = datetime.fromtimestamp(self._boot_at, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        return 0, f"{self._boot_id}\n{boot}\n"

    def _cmd_reboot_schedule(self) -> tuple[int, str]:
        if not self.tunnel_up or self.server_down():
            return 255, ""
        at = self._clock() + 3 + 4                                # timer + shutdown time
        self._outage = (at, at + self.reboot_down_s)
        self._rebooted = False
        return 0, "Running timer as unit: vpnpanel-reboot.timer\nWill run service as unit: vpnpanel-reboot.service\n"

    def _cmd_boot_services(self) -> tuple[int, str]:
        if not self.tunnel_up or self.server_down():
            return 255, ""
        return 0, "active\nactive\nactive\nactive\n"

    # -- jobs: streamed commands (real captured output, played back line by line) ----------------
    def stream(self, name: str, on_line: OnLine, cancel: threading.Event | None = None) -> int:
        fn = getattr(self, f"_stream_{name}", None)
        if fn is None:
            raise KeyError(f"demo has no fixture for stream: {name}")
        rc, lines = fn()
        for line in lines:
            if self.stream_delay:
                time.sleep(self.stream_delay)
            if on_line(line) or (cancel is not None and cancel.is_set()):
                return STOPPED
        return rc

    def _stream_monthly_check(self) -> tuple[int, list[str]]:
        return 0, _fixture("job_monthly_check.txt").splitlines()

    def _stream_backup(self) -> tuple[int, list[str]]:
        if not self.tunnel_up or self.server_down():
            return 255, ["ssh: connect to host 10.8.0.1 port 22: Operation timed out"]
        name = datetime.fromtimestamp(self._clock(), timezone.utc).strftime("wg-backup-%Y%m%d-%H%M%S.tar.gz.age")
        lines = _fixture("job_backup.txt").splitlines()
        lines = [re.sub(r"wg-backup-\d{8}-\d{6}\.tar\.gz\.age", name, l) for l in lines]
        self._backups = [b for b in self._backups if b[0] != name] + [(name, self._clock())]
        return 0, lines

    def _unit_start(self, unit: str, fixture: str) -> tuple[int, list[str]]:
        if not self.tunnel_up or self.server_down():
            return 255, []
        first = json.loads(_fixture(fixture).splitlines()[0])
        return 0, [f"Running as unit: {unit}.service; invocation ID: {first['INVOCATION_ID']}"]

    def _stream_upgrade_start(self) -> tuple[int, list[str]]:
        return self._unit_start("apt-monthly", "journal_apt-monthly.jsonl")

    def _stream_upgrade_follow(self) -> tuple[int, list[str]]:
        self._upgraded = True
        return 0, _fixture("journal_apt-monthly.jsonl").splitlines()

    def _stream_agh_update_start(self) -> tuple[int, list[str]]:
        return self._unit_start("agh-update", "journal_agh-update.jsonl")

    def _stream_agh_update_follow(self) -> tuple[int, list[str]]:
        return 0, _fixture("journal_agh-update.jsonl").splitlines()

    def _stream_speedtest(self) -> tuple[int, list[str]]:
        """The real capture with the numbers varied; ~8 s of 'load' instead of 33 (0 s in tests)."""
        if not self.tunnel_up:
            return -1, ["[speedtest] timeout after 75 s"]
        d = json.loads(_fixture("networkquality.json"))
        d["dl_throughput"] = int(d["dl_throughput"] * self._rng.uniform(0.85, 1.05))
        d["ul_throughput"] = int(d["ul_throughput"] * self._rng.uniform(0.85, 1.05))
        d["responsiveness"] = d["responsiveness"] * self._rng.uniform(0.7, 1.5)
        if self.stream_delay:
            self._load_until = self._clock() + 8
            time.sleep(8)
        return 0, [json.dumps(d)]                  # one line: the playback delay is per line

    # -- filesystem facts ---------------------------------------------------------------------
    def backups(self) -> list[tuple[str, float]]:
        return list(self._backups)

    def backup_size(self, name: str) -> int | None:
        backup_path(name)
        return 11_873 if any(n == name for n, _ in self._backups) else None

    def delete_backup(self, name: str) -> None:
        backup_path(name)
        if not any(n == name for n, _ in self._backups):
            raise FileNotFoundError(name)
        self._backups = [b for b in self._backups if b[0] != name]

    def age_key_present(self) -> bool:
        return True

    def close(self) -> None:
        pass



class FakeAdGuard:
    """A tiny in-memory AdGuard Home for demo mode: answers the same endpoints with the captured
    JSON (tests/fixtures/agh_*.json), and keeps protection + user rules as state, so pause, block,
    unblock and undo really work in the demo, and the query log reflects the rules."""

    def __init__(self, demo: DemoSource, clock: Callable[[], float]) -> None:
        self._demo, self._clock = demo, clock
        self.rules: list[str] = []
        self.paused_until: float | None = None
        self.calls: list[str] = []                        # for tests

    def __call__(self, name: str, method: str, path: str, query: dict[str, Any] | None, body: Any) -> tuple[int, bytes]:
        if not self._demo.tunnel_up:
            raise AghError("unreachable", f"{config.SERVER_WG_IP}: no route (tunnel down)")
        self.calls.append(name)
        handler = getattr(self, f"_{name}")
        return 200, json.dumps(handler(query or {}, body)).encode()

    def _paused(self) -> float:
        now = self._clock()
        if self.paused_until and self.paused_until <= now:
            self.paused_until = None
        return (self.paused_until - now) if self.paused_until else 0.0

    def _status(self, q: dict[str, Any], body: Any) -> dict[str, Any]:
        d = json.loads(_fixture("agh_status.json"))
        left = self._paused()
        d["protection_enabled"] = left == 0
        d["protection_disabled_duration"] = int(left * 1000)
        return d

    def _stats(self, q: dict[str, Any], body: Any) -> dict[str, Any]:
        d = json.loads(_fixture("agh_stats.json"))
        # Grow the current hour a little on every call, so the numbers tick in the demo.
        grow = int((self._clock() - self._demo._t0) / 10)
        d["dns_queries"][-1] += grow * 3
        d["blocked_filtering"][-1] += grow
        d["num_dns_queries"] += grow * 3
        d["num_blocked_filtering"] += grow
        return d

    def _filtering(self, q: dict[str, Any], body: Any) -> dict[str, Any]:
        d = json.loads(_fixture("agh_filtering.json"))
        stamp = datetime.fromtimestamp(self._clock() - 3 * 3600 - 420, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")
        for f in d["filters"]:
            if f.get("enabled"):
                f["last_updated"] = stamp
        d["user_rules"] = list(self.rules)
        return d

    def _version(self, q: dict[str, Any], body: Any) -> dict[str, Any]:
        d = json.loads(_fixture("agh_version.json"))
        if self._demo.warnings:
            d.update(new_version="v1.0.4", announcement="AdGuard Home v1.0.4 is now available!",
                     announcement_url="https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4", can_autoupdate=True)
        return d

    def _querylog(self, q: dict[str, Any], body: Any) -> dict[str, Any]:
        d = json.loads(_fixture("agh_querylog.json"))
        now = self._clock()
        newest = max(t for t in (_epoch(e["time"]) for e in d["data"]) if t)
        rows = []
        for e in d["data"]:
            t = _epoch(e["time"]) + (now - 4 - newest)            # move the log to "just now"
            e["time"] = datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f000Z")
            self._apply_rules(e)
            rows.append(e)
        search = str(q.get("search") or "").lower()
        if search:
            rows = [e for e in rows if search in e["question"]["name"] or search in e.get("client", "")]
        reasons = q.get("reason")
        if reasons:
            rows = [e for e in rows if e.get("reason") in reasons]
        d["data"] = rows[: int(q.get("limit") or 500)]
        return d

    def _apply_rules(self, e: dict[str, Any]) -> None:
        """Make the log agree with the demo's user rules: same-or-parent domain match, like ||d^."""
        name = e["question"]["name"].rstrip(".")
        parts = name.split(".")
        for i in range(len(parts) - 1):
            d = ".".join(parts[i:])
            if allow_rule(d) in self.rules:
                e.update(reason="NotFilteredWhiteList", rules=[{"filter_list_id": 0, "text": allow_rule(d)}])
                return
            if block_rule(d) in self.rules:
                e.update(reason="FilteredBlackList", rules=[{"filter_list_id": 0, "text": block_rule(d)}],
                         answer=[{"type": "A", "value": "0.0.0.0", "ttl": 10}])
                return

    def _check_host(self, q: dict[str, Any], body: Any) -> dict[str, Any]:
        e: dict[str, Any] = {"question": {"name": str(q.get("name", ""))}, "reason": "NotFilteredNotFound", "rules": []}
        self._apply_rules(e)
        return {"reason": e["reason"], "rules": e["rules"]}

    def _protection(self, q: dict[str, Any], body: Any) -> str:
        if body.get("enabled"):
            self.paused_until = None
        else:
            self.paused_until = self._clock() + int(body.get("duration") or 0) / 1000
        return "OK"

    def _set_rules(self, q: dict[str, Any], body: Any) -> str:
        self.rules = [str(r) for r in body.get("rules") or []]
        return "OK"


def _epoch(s: str) -> float:
    return datetime.fromisoformat(re.sub(r"(\.\d{6})\d*", r"\1", s).replace("Z", "+00:00")).timestamp()


class FakeHealthchecks:
    """Healthchecks.io for demo mode: the real captured answers (tests/fixtures/hc_capture.json,
    unique keys masked), with every timestamp moved so the capture time becomes "now"."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self.calls: list[str] = []

    def __call__(self, path: str, key: str) -> tuple[int, bytes]:
        self.calls.append(path)
        cap = json.loads(_fixture("hc_capture.json"))
        shift = self._clock() - cap["captured_at"]

        def move(v: Any) -> Any:
            if isinstance(v, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00", v):
                return datetime.fromtimestamp(datetime.fromisoformat(v).timestamp() + shift, timezone.utc).isoformat(timespec="seconds")
            if isinstance(v, dict):
                return {k: move(x) for k, x in v.items()}
            if isinstance(v, list):
                return [move(x) for x in v]
            return v
        if path == "/checks/":
            return 200, json.dumps(move(cap["checks"])).encode()
        m = re.fullmatch(r"/checks/([\w-]+)/flips/", path)
        if m and m.group(1) in cap["flips"]:
            return 200, json.dumps(move(cap["flips"][m.group(1)])).encode()
        return 404, b'{"error": "not found"}'
