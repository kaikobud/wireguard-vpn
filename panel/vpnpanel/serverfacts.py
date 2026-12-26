"""Agent JSON -> typed values. Pure functions, unit-tested against real captured output
(tests/fixtures/agent_*.json, keys and my home IP masked).

The agent (panel/server/vpnpanel-agent) only collects raw command output; all parsing happens here,
on the Mac, so a parser bug is fixed and tested without touching a root-owned file on the server.
Each `*_view` function turns one tier into the small JSON the cards render.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

AGENT_VERSION = 1
Facts = dict[str, Any]


@dataclass(frozen=True)
class Envelope:
    tier: str
    host_now: float         # the server's clock when it answered
    took_ms: int            # time spent inside the agent (excludes SSH)
    facts: Facts


def parse_envelope(text: str, tier: str) -> Envelope:
    """Validate the agent's answer. Raises ValueError on anything unexpected, so a half-written or
    foreign answer is treated as a failed call instead of being rendered."""
    try:
        d = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"agent output is not JSON: {e}") from None
    if not isinstance(d, dict) or d.get("tier") != tier or not isinstance(d.get("facts"), dict):
        raise ValueError("agent output has the wrong shape")
    if d.get("agent") != AGENT_VERSION:
        raise ValueError(f"agent version {d.get('agent')} on the server, panel expects {AGENT_VERSION}: reinstall it")
    return Envelope(tier, float(d.get("host_now", 0)), int(d.get("took_ms", 0)), d["facts"])


def out(fact: Any) -> str:
    """stdout of a command fact, '' if it failed or wasn't run (tool missing). Matches how the shell
    script treats a failed command inside $(...): empty text."""
    if isinstance(fact, dict) and fact.get("rc") == 0:
        return str(fact.get("out", ""))
    return ""


# -- small text formats -------------------------------------------------------------------------
def parse_wg_kv(text: str) -> dict[str, list[str]]:
    """`wg show wg0 <latest-handshakes|transfer|endpoints|allowed-ips|persistent-keepalive>`:
    `<pubkey>\\t<value>[\\t<value>]` per peer."""
    rows: dict[str, list[str]] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0].strip():
            rows[parts[0].strip()] = [p.strip() for p in parts[1:]]
    return rows


def parse_systemctl_show(text: str) -> dict[str, dict[str, str]]:
    """`systemctl show -p ... unit1 unit2`: one KEY=value block per unit, blocks separated by a blank
    line, properties in no particular order. Keyed by Id."""
    units: dict[str, dict[str, str]] = {}
    for block in re.split(r"\n\s*\n", text.strip()):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if "Id" in props:
            units[props["Id"]] = props
    return units


def systemd_ts(value: str | None) -> float | None:
    """'Sat 2026-12-26 07:30:03 UTC' -> epoch; '' or 'n/a' -> None. The server runs in UTC."""
    if not value:
        return None
    m = re.search(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC", value)
    if not m:
        return None
    return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


@dataclass(frozen=True)
class Disk:
    size: int
    used: int
    avail: int
    pct: int                # df's own rounding (Use%), the number monthly-check.sh compares


def parse_df(text: str) -> Disk | None:
    """`df -B1 --output=size,used,avail,pcent /`: a header, then one row of bytes."""
    lines = text.strip().splitlines()
    if len(lines) < 2:
        return None
    f = lines[-1].split()
    try:
        return Disk(int(f[0]), int(f[1]), int(f[2]), int(f[3].rstrip("%")))
    except (IndexError, ValueError):
        return None


def parse_free_m(text: str) -> tuple[int, int] | None:
    """`free -m` -> (available MB, total MB): columns 7 and 2 of the Mem: row, like the script's awk."""
    for line in text.splitlines():
        f = line.split()
        if f and f[0] == "Mem:" and len(f) >= 7:
            return int(f[6]), int(f[1])
    return None


def parse_meminfo_kb(text: str) -> tuple[int, int] | None:
    """/proc/meminfo -> (MemTotal, MemAvailable) in kB, for the live RAM bar."""
    vals = {}
    for line in text.splitlines():
        k, _, v = line.partition(":")
        if k in ("MemTotal", "MemAvailable"):
            vals[k] = int(v.split()[0])
    if len(vals) < 2:
        return None
    return vals["MemTotal"], vals["MemAvailable"]


def parse_loadavg(text: str) -> tuple[float, float, float] | None:
    f = text.split()
    try:
        return float(f[0]), float(f[1]), float(f[2])
    except (IndexError, ValueError):
        return None


def parse_uptime_s(text: str) -> float | None:
    try:
        return float(text.split()[0])
    except (IndexError, ValueError):
        return None


def parse_fail2ban(text: str) -> list[tuple[str, str]]:
    """`fail2ban-client status sshd` tree -> [(label, value)] in order, e.g. ('Currently banned:', '0').
    Same as the script's awk: split on the tab, strip the tree drawing (` |`-`) from the label."""
    rows = []
    for line in text.splitlines():
        if "\t" in line:
            label, value = line.split("\t", 1)
            rows.append((re.sub(r"^[ |`-]+", "", label), value))
    return rows


def fail2ban_bans(text: str) -> dict[str, int | None]:
    d = {k.rstrip(":"): v for k, v in parse_fail2ban(text)}

    def num(k: str) -> int | None:
        return int(d[k]) if d.get(k, "").strip().isdigit() else None
    return {"current": num("Currently banned"), "total": num("Total banned"),
            "failed_now": num("Currently failed"), "failed_total": num("Total failed")}


@dataclass(frozen=True)
class Upgradable:
    name: str
    suite: str              # e.g. 'noble-updates', 'noble-security'
    version: str


def parse_apt_upgradable(text: str) -> list[Upgradable]:
    """`apt list --upgradable` stdout: 'Listing...' then `name/suite[,suite] version arch [upgradable from: x]`."""
    pkgs = []
    for line in text.splitlines():
        if "/" not in line:
            continue
        name, _, rest = line.partition("/")
        f = rest.split()
        pkgs.append(Upgradable(name, f[0] if f else "", f[1] if len(f) > 1 else ""))
    return pkgs


def apt_counts(text: str) -> tuple[int, int]:
    """(total, security) exactly as monthly-check.sh counts them: `grep -c /` and `grep -c -- -security`."""
    lines = text.splitlines()
    return sum("/" in l for l in lines), sum("-security" in l for l in lines)


def version_key(v: str) -> list[tuple[int, int | str]]:
    """Sort key close to GNU `sort -V` for kernel names like 6.8.0-106-generic: digit runs compare
    as numbers, so -106 < -163 and 6.8.0-9 < 6.8.0-10 (plain string sort gets both wrong)."""
    return [(0, int(t)) if t.isdigit() else (1, t) for t in re.findall(r"\d+|\D+", v)]


def newest_kernel(names: list[str]) -> str:
    return max(names, key=version_key) if names else ""


def wan_iface(route_text: str) -> str:
    """`ip -o -4 route show to default` -> field 5 of the first line (the script's awk)."""
    for line in route_text.splitlines():
        f = line.split()
        if len(f) >= 5:
            return f[4]
    return ""


def wg_ipv4(addr_text: str) -> str:
    """`ip -o -4 addr show wg0` -> '10.8.0.1'."""
    for line in addr_text.splitlines():
        f = line.split()
        if len(f) >= 4 and f[2] == "inet":
            return f[3].split("/")[0]
    return ""


@dataclass(frozen=True)
class Period:
    year: int
    month: int
    day: int | None
    rx: int
    tx: int


def parse_vnstat(text: str) -> dict[str, dict[str, Any]]:
    """`vnstat --json m|d N` (all interfaces) -> {iface: {"created": epoch, "periods": [Period]}}.
    jsonversion 2: bytes, months under traffic.month, days under traffic.day."""
    try:
        d = json.loads(text)
    except json.JSONDecodeError:
        return {}
    res: dict[str, dict[str, Any]] = {}
    for itf in d.get("interfaces", []):
        t = itf.get("traffic", {})
        rows = t.get("month") or t.get("day") or []
        res[itf.get("name", "?")] = {
            "created": itf.get("created", {}).get("timestamp"),
            "periods": [Period(r["date"]["year"], r["date"]["month"], r["date"].get("day"), int(r["rx"]), int(r["tx"]))
                        for r in rows],
        }
    return res


# -- views: one tier -> what the cards render ------------------------------------------------------
UNIT_LABELS = {
    "wg-quick@wg0.service": "WireGuard (wg0)",
    "AdGuardHome.service": "AdGuard Home",
    "fail2ban.service": "fail2ban",
    "ssh.socket": "sshd (socket)",
    "wg-healthcheck.timer": "health ping",
    "wg-traffic-check.timer": "traffic check",
    "apt-daily-upgrade.timer": "auto-updates",
    "vnstat.service": "vnStat",
}


def live_view(env: Envelope, names: dict[str, str]) -> dict[str, Any]:
    f = env.facts
    hs, tr, ep = (parse_wg_kv(out(f.get(k))) for k in ("wg_handshakes", "wg_transfer", "wg_endpoints"))
    peers = []
    for pub in sorted(set(hs) | set(tr)):
        epoch = int(hs[pub][0]) if pub in hs and hs[pub][0].isdigit() else 0
        rx_tx = tr.get(pub, ["0", "0"])
        peers.append({"name": names.get(pub, "?"), "key": pub[:8] + "…", "hs_epoch": epoch,
                      "endpoint": ep.get(pub, ["(none)"])[0],
                      "rx": int(rx_tx[0]) if rx_tx[0].isdigit() else 0,       # bytes the server received from it
                      "tx": int(rx_tx[1]) if len(rx_tx) > 1 and rx_tx[1].isdigit() else 0})
    mem = parse_meminfo_kb(f.get("meminfo") or "")
    return {"peers": peers, "load": parse_loadavg(f.get("loadavg") or ""),
            "mem_kb": {"total": mem[0], "avail": mem[1]} if mem else None,
            "uptime_s": parse_uptime_s(f.get("uptime") or ""), "ok": bool(out(f.get("wg_handshakes")))}


def status_view(env: Envelope, now: float) -> dict[str, Any]:
    f = env.facts
    units = parse_systemctl_show(out(f.get("units")))
    svc = []
    for uid, label in UNIT_LABELS.items():
        u = units.get(uid, {})
        row: dict[str, Any] = {"id": uid, "label": label, "active": u.get("ActiveState", "unknown"),
                               "sub": u.get("SubState", ""), "load": u.get("LoadState", "unknown"),
                               "since": systemd_ts(u.get("ActiveEnterTimestamp"))}
        if uid.endswith(".timer"):
            service = units.get(uid.replace(".timer", ".service"), {})
            row.update({"last": systemd_ts(u.get("LastTriggerUSec")), "next": systemd_ts(u.get("NextElapseUSecRealtime")),
                        "result": service.get("Result") if service else None})
        svc.append(row)
    disk = parse_df(out(f.get("df")))
    free = parse_free_m(out(f.get("free")))
    boot = f.get("boot_kernels") or []
    vm, vd = parse_vnstat(out(f.get("vnstat_m"))), parse_vnstat(out(f.get("vnstat_d")))
    env_f = f.get("monitor_env") or {}
    wan = env_f.get("WAN_IF") or wan_iface(out(f.get("route_default"))) or "eth0"
    allowed = parse_wg_kv(out(f.get("wg_allowed")))
    keepalive = parse_wg_kv(out(f.get("wg_keepalive")))
    failed = [l.split()[0] for l in out(f.get("failed")).splitlines() if l.split()]
    return {
        "host": f.get("hostname"), "os": out(f.get("lsb")).strip(), "uptime_p": out(f.get("uptime_p")).strip(),
        "services": svc,
        "failed": failed,
        "kernel": {"running": f.get("uname_r"), "newest": newest_kernel(boot), "installed": len(boot)},
        "reboot": {"required": bool(f.get("reboot_required")),
                   "pkgs": (f.get("reboot_pkgs") or "").split()},
        "disk": disk.__dict__ if disk else None,
        "mem_mb": {"avail": free[0], "total": free[1]} if free else None,
        "traffic": traffic_view(vm.get(wan), vd.get(wan), env_f, now, wan),
        "wg0_month": _month_bytes(vm.get("wg0"), now),
        "fail2ban": fail2ban_bans(out(f.get("fail2ban"))) if f.get("fail2ban") else None,
        "ssh_keys": f.get("ssh_keys"),
        "peers_conf": {"sections": (f.get("wg_conf") or {}).get("peer_sections"),
                       "allowed": {k[:8] + "…": v[0] for k, v in allowed.items()},
                       "keepalive": {k[:8] + "…": v[0] for k, v in keepalive.items()}},
        "listen_port": out(f.get("wg_port")).strip(),
        "masquerade": sum("MASQUERADE" in l for l in out(f.get("ipt_nat_post")).splitlines()),
        "input_rules": max(0, len(out(f.get("ipt_input")).splitlines()) - 1),
        "agh": {"installed": bool(f.get("agh_installed")),
                "version": (out(f.get("agh_version")).split() or [""])[-1]},
    }


def _month_bytes(vn: dict[str, Any] | None, now: float) -> dict[str, int] | None:
    if not vn:
        return None
    d = datetime.fromtimestamp(now, timezone.utc)
    for p in vn["periods"]:
        if (p.year, p.month) == (d.year, d.month):
            return {"rx": p.rx, "tx": p.tx}
    return {"rx": 0, "tx": 0}


def traffic_view(vm: dict[str, Any] | None, vd: dict[str, Any] | None, env_f: dict[str, str],
                 now: float, wan: str) -> dict[str, Any] | None:
    """This month's WAN traffic vs the allowance, counted like wg-traffic-check (TRAFFIC_COUNT tx|both,
    decimal GB), plus a straight-line projection to month end.

    The projection uses the average rate since the later of: the 1st of the month, or the day vnStat
    started counting (created). Otherwise a server set up on the 25th would look idle for 24 days."""
    if not vm:
        return None
    month = _month_bytes(vm, now) or {"rx": 0, "tx": 0}
    count = env_f.get("TRAFFIC_COUNT", "tx")
    used = month["tx"] + (month["rx"] if count == "both" else 0)
    cap_gb = int(env_f["TRAFFIC_CAP_GB"]) if env_f.get("TRAFFIC_CAP_GB", "").isdigit() else None
    d = datetime.fromtimestamp(now, timezone.utc)
    start = datetime(d.year, d.month, 1, tzinfo=timezone.utc).timestamp()
    nxt = datetime(d.year + (d.month == 12), d.month % 12 + 1, 1, tzinfo=timezone.utc).timestamp()
    since = max(start, float(vm.get("created") or start))
    elapsed = max(1.0, now - since)
    projected = used + used / elapsed * max(0.0, nxt - now)
    days = []
    if vd:
        by_day = {p.day: p for p in vd["periods"] if (p.year, p.month) == (d.year, d.month)}
        n_days = round((nxt - start) / 86400)
        for day in range(1, n_days + 1):
            p = by_day.get(day)
            days.append(None if p is None else p.tx + (p.rx if count == "both" else 0))
    return {"iface": wan, "rx": month["rx"], "tx": month["tx"], "used": used, "count": count,
            "cap_bytes": cap_gb * 10**9 if cap_gb else None, "cap_gb": cap_gb,
            "warn_pct": int(env_f["TRAFFIC_WARN_PCT"]) if env_f.get("TRAFFIC_WARN_PCT", "").isdigit() else None,
            "projected": round(projected), "basis_days": round(elapsed / 86400, 1),
            "month_frac": round((now - start) / (nxt - start), 4), "today": d.day, "days": days}


def slow_view(env: Envelope) -> dict[str, Any]:
    f = env.facts
    apt_text = out(f.get("apt_upgradable"))
    pkgs = parse_apt_upgradable(apt_text)
    total, sec = apt_counts(apt_text)
    j = f.get("journal_err") or {}
    latest = out(f.get("agh_latest")).strip()
    return {
        "updates": {"total": total, "security": sec,
                    "pkgs": [{"name": p.name, "suite": p.suite, "version": p.version} for p in pkgs[:40]]},
        "lists_at": f.get("apt_lists_stamp"),
        "uu_last": uu_epoch(f.get("uu_last")),
        "journal": {"count": j.get("count"), "tail": j.get("tail", [])},
        "agh_latest": latest.rsplit("/", 1)[-1] if latest else None,
        "server_ip": out(f.get("server_exit_ip")).strip() or None,
    }


def uu_epoch(line: str | None) -> float | None:
    """'2026-12-26 06:41:04,357 INFO Starting ...' -> epoch (server log time is UTC)."""
    if not line or len(line) < 19:
        return None
    try:
        return datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None
