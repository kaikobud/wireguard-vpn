"""The health report, line for line the same as server/monthly-check.sh.

Why re-implement instead of running the script: the script takes ~5 s, asks GitHub and
ifconfig.me, and sends two test queries through AdGuard Home every time. Fine once a month, too much
for a page that refreshes. Here each line is computed from agent facts the panel already has,
at the cadence of the tier the fact comes from (status 60 s, slow 30 min).

The price is two copies of the same logic, which can drift apart. Guard rails:
- every line keeps the script's exact wording, order and thresholds (comments point at the script);
- `./panel/run.sh --parity` runs the real script and this module side by side and diffs them;
- tests/test_monthly.py pins each OK/WARN text against the real fixtures.

A line whose fact hasn't arrived yet (slow tier not run since start) has level "pending" and isn't
counted, rather than guessing.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from . import config
from .serverfacts import (Envelope, apt_counts, newest_kernel, out, parse_df, parse_fail2ban, parse_free_m,
                          parse_systemctl_show, parse_wg_kv, uu_epoch, wan_iface, wg_ipv4)

Level = Literal["ok", "warn", "info", "pending"]
WG_IF = "wg0"
CONF = f"/etc/wireguard/{WG_IF}.conf"
UU_LOG = "/var/log/unattended-upgrades/unattended-upgrades.log"


@dataclass(frozen=True)
class Line:
    id: str           # stable, so the UI can animate a level change on the same line
    level: Level
    text: str         # exactly what monthly-check.sh prints after "OK    " / "WARN  " / "INFO  "
    cmd: str          # the command behind it: the panel teaches, it doesn't hide
    section: str      # "server" | "mac"
    tier: str         # where the fact comes from: status | slow | mac
    card: str = ""    # which card has the details

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _utc(epoch: float, fmt: str) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime(fmt)


def header(status: Envelope | None) -> str:
    if status is None:
        return "== Server: (not checked yet)"
    f = status.facts
    up = re.sub(r"^up ", "", out(f.get("uptime_p")).strip())
    return f"== Server: {f.get('hostname')}, {out(f.get('lsb')).strip()}, up {up}"


def server_lines(st: Envelope, sl: Envelope | None, now: float) -> list[Line]:
    f, s = st.facts, (sl.facts if sl else None)
    L: list[Line] = []

    def add(id: str, level: Level, text: str, cmd: str, tier: str = "status", card: str = "") -> None:
        L.append(Line(id, level, text, cmd, "server", tier, card))

    def pending(id: str, what: str, cmd: str, card: str = "") -> None:
        add(id, "pending", f"{what}: waiting for the first slow check", cmd, "slow", card)

    units = parse_systemctl_show(out(f.get("units")))

    def active(uid: str) -> bool:
        return units.get(uid, {}).get("ActiveState") == "active"

    # -- WireGuard
    if active(f"wg-quick@{WG_IF}.service"):
        add("wg_active", "ok", f"wg-quick@{WG_IF} is active", f"systemctl is-active wg-quick@{WG_IF}", card="wireguard")
    else:
        add("wg_active", "warn", f"wg-quick@{WG_IF} is NOT active (systemctl status wg-quick@{WG_IF})",
            f"systemctl is-active wg-quick@{WG_IF}", card="wireguard")
    live_keys = [l for l in out(f.get("wg_peers")).splitlines() if l.strip()]
    live = len(out(f.get("wg_peers")).splitlines())          # wc -l
    conf = f.get("wg_conf") or {}
    saved = conf.get("peer_sections", 0)
    cmd = f"wg show {WG_IF} peers | wc -l; grep -c '^\\[Peer\\]' {CONF}"
    if live == saved:
        add("peers", "ok", f"{live} peer(s) live, {saved} in {CONF}", cmd, card="wireguard")
    else:
        add("peers", "warn", f"{live} peer(s) live but {saved} in {CONF} (a wg set that was never saved?)", cmd, card="wireguard")
    if f.get("wg_status_sh"):
        names = conf.get("names") or {}
        if any(k not in names for k in live_keys):
            add("peer_names", "warn", f"a live peer has no '### Client <name>' comment in {CONF}: unknown device?",
                "wg-status.sh", card="wireguard")

    # -- Firewall
    masq = sum("MASQUERADE" in l for l in out(f.get("ipt_nat_post")).splitlines())
    if masq == 1:
        add("masq", "ok", "exactly 1 MASQUERADE rule", "iptables -t nat -S POSTROUTING | grep -c MASQUERADE", card="security")
    else:
        add("masq", "warn", f"{masq} MASQUERADE rules, expected 1 (Part 2.7 and 5.2: never iptables-restore then restart wg)",
            "iptables -t nat -S POSTROUTING | grep -c MASQUERADE", card="security")
    rules = out(f.get("ipt_input")).splitlines()

    def accepted_outside_wg(port_re: str) -> str:
        return "\n".join(r for r in rules if re.search(rf"--dport {port_re}( |$)", r) and "-j ACCEPT" in r
                         and f"-i {WG_IF}" not in r)
    open22 = accepted_outside_wg("22")
    if not open22:
        add("ssh_wg_only", "ok", f"SSH (22) is accepted only on {WG_IF}", "iptables -S INPUT | grep -- '--dport 22'", card="security")
    else:
        add("ssh_wg_only", "warn", f"SSH accepted outside {WG_IF}: {open22}", "iptables -S INPUT | grep -- '--dport 22'", card="security")
    policy = rules[0] if rules else ""
    if (rules and re.search(r"-j (REJECT|DROP)", rules[-1])) or policy == "-P INPUT DROP":
        add("input_final", "ok", "INPUT ends in REJECT/DROP", "iptables -S INPUT | tail -1", card="security")
    else:
        add("input_final", "warn", "INPUT has no final REJECT/DROP: everything not matched is accepted",
            "iptables -S INPUT | tail -1", card="security")

    # -- Updates
    uu_cmd = f"grep 'Starting unattended upgrades script' {UU_LOG} | tail -1"
    if s is None:
        pending("uu", "unattended-upgrades last run", uu_cmd, "updates")
    else:
        line = s.get("uu_last") or ""
        last_run, t = line[:19], uu_epoch(line)
        if last_run and t is not None:
            age_d = int((now - t) // 86400)
            if age_d <= 2:
                add("uu", "ok", f"unattended-upgrades last ran {last_run} UTC", uu_cmd, "slow", "updates")
            else:
                add("uu", "warn", f"unattended-upgrades last ran {age_d} days ago ({last_run}): systemctl list-timers 'apt-daily*'",
                    uu_cmd, "slow", "updates")
        else:
            add("uu", "warn", f"no unattended-upgrades run found in {UU_LOG}", uu_cmd, "slow", "updates")
    if s is None:
        pending("security_updates", "security updates", "apt list --upgradable", "updates")
    else:
        stamp = s.get("apt_lists_stamp")
        lists = _utc(stamp, "%Y-%m-%d %H:%M") if stamp else "unknown"
        upg, sec = apt_counts(out(s.get("apt_upgradable")))
        if sec > 0:
            add("security_updates", "warn", f"{sec} security update(s) not installed yet (held back or phased?): apt list --upgradable",
                "apt list --upgradable | grep -- -security", "slow", "updates")
        else:
            add("security_updates", "ok", f"no security updates waiting (package lists from {lists} UTC)",
                "apt list --upgradable | grep -- -security", "slow", "updates")
        if upg > 0:
            add("updates_total", "info", f"{upg} update(s) waiting in total: the monthly full-upgrade installs them (Part 6.3)",
                "apt list --upgradable", "slow", "updates")
    if f.get("reboot_required"):
        pkgs = (f.get("reboot_pkgs") or "").replace("\n", " ")     # tr '\n' ' '
        add("reboot", "warn", f"reboot pending for: {pkgs}(tonight's auto-reboot should take it, or reboot now: Part 6.3)",
            "cat /run/reboot-required.pkgs", card="updates")
    else:
        add("reboot", "ok", "no reboot pending", "test -f /run/reboot-required", card="updates")
    newest, running = newest_kernel(f.get("boot_kernels") or []), f.get("uname_r", "")
    kcmd = "uname -r; ls /boot/vmlinuz-* | sort -V | tail -1"
    if newest == running:
        add("kernel", "ok", f"running the newest installed kernel ({newest})", kcmd, card="updates")
    else:
        add("kernel", "warn", f"running kernel {running}, newest installed is {newest}: reboot", kcmd, card="updates")

    # -- Health
    failed = "".join(l.split()[0] + " " for l in out(f.get("failed")).splitlines() if l.split())
    if not failed:
        add("failed_units", "ok", "no failed systemd units", "systemctl --failed", card="server")
    else:
        add("failed_units", "warn", f"failed units: {failed}(systemctl status <unit>; clear with systemctl reset-failed <unit>)",
            "systemctl --failed", card="server")
    jcmd = "journalctl -p err --since '31 days ago'"
    if s is None:
        pending("journal", "journal errors", jcmd, "server")
    else:
        errs = (s.get("journal_err") or {}).get("count", 0)
        add("journal", "info", f"{errs} error-level journal line(s) in 31 days (look: journalctl -p err --since '31 days ago')",
            jcmd, "slow", "server")
    disk = parse_df(out(f.get("df")))
    pct = disk.pct if disk else 0
    if pct < 80:
        add("disk", "ok", f"root disk {pct}% used", "df --output=pcent /", card="server")
    else:
        add("disk", "warn", f"root disk {pct}% used: apt clean; journalctl --vacuum-size=200M", "df --output=pcent /", card="server")
    mem = parse_free_m(out(f.get("free"))) or (0, 0)
    add("memory", "info", f"memory available: {mem[0]} MB of {mem[1]} MB", "free -m", card="server")

    # -- Monitoring (Part 6.2)
    for u in ("wg-healthcheck", "wg-traffic-check"):
        timer, service = units.get(f"{u}.timer", {}), units.get(f"{u}.service", {})
        tcmd = f"systemctl is-active {u}.timer; systemctl show -p Result --value {u}.service"
        if timer.get("LoadState", "not-found") == "not-found":
            add(f"timer_{u}", "info", f"{u}.timer not installed (Part 6.2)", tcmd, card="services")
            continue
        res = service.get("Result", "")
        state = timer.get("ActiveState", "unknown")
        if state == "active" and res == "success":
            add(f"timer_{u}", "ok", f"{u}.timer active, last run: {res}", tcmd, card="services")
        else:
            add(f"timer_{u}", "warn", f"{u}.timer {state}, last run: {res} (journalctl -u {u}.service)", tcmd, card="services")

    # -- AdGuard Home (Part 8), only if installed
    if f.get("agh_installed"):
        dns_ip = wg_ipv4(out(f.get("wg_addr")))
        if active("AdGuardHome.service"):
            add("agh_active", "ok", "AdGuardHome is active", "systemctl is-active AdGuardHome", card="services")
        else:
            add("agh_active", "warn", f"AdGuardHome is NOT active: clients with DNS = {dns_ip} can't resolve (journalctl -u AdGuardHome)",
                "systemctl is-active AdGuardHome", card="services")
        rcmd = f"dig +short @{dns_ip} example.org A"
        bcmd = f"dig +short @{dns_ip} doubleclick.net A"
        if s is None:
            pending("agh_resolves", "AdGuard Home resolving", rcmd, card="adguard")
            pending("agh_blocks", "AdGuard Home blocking", bcmd, card="adguard")
        else:
            if any(re.fullmatch(r"[0-9.]+", l) for l in out(s.get("dig_example")).splitlines()):
                add("agh_resolves", "ok", f"AdGuard Home resolves example.org on {dns_ip}", rcmd, "slow", card="adguard")
            else:
                add("agh_resolves", "warn", f"AdGuard Home on {dns_ip} did not resolve example.org (upstream down? dashboard > Settings > DNS)",
                    rcmd, "slow", card="adguard")
            blocked = (out(s.get("dig_doubleclick")).splitlines() or [""])[0]
            if blocked == "0.0.0.0":
                add("agh_blocks", "ok", "AdGuard Home blocks doubleclick.net", bcmd, "slow", card="adguard")
            else:
                add("agh_blocks", "warn", f"doubleclick.net answered '{blocked}', expected 0.0.0.0 (protection off, or filter lists missing?)",
                    bcmd, "slow", card="adguard")
        open_dns = accepted_outside_wg("(53|80)")
        if not open_dns:
            add("agh_wg_only", "ok", f"DNS (53) and dashboard (80) are accepted only on {WG_IF}",
                "iptables -S INPUT | grep -E -- '--dport (53|80)'", card="security")
        else:
            add("agh_wg_only", "warn", f"DNS/dashboard accepted outside {WG_IF} (open resolver?): {open_dns}",
                "iptables -S INPUT | grep -E -- '--dport (53|80)'", card="security")
        have = (out(f.get("agh_version")).split() or [""])[-1]
        vcmd = "/opt/AdGuardHome/AdGuardHome --version; curl -sI github.com/AdguardTeam/AdGuardHome/releases/latest"
        if s is None:
            pending("agh_version", "AdGuard Home latest release", vcmd, card="adguard")
        else:
            latest = out(s.get("agh_latest")).strip().rsplit("/", 1)[-1] if out(s.get("agh_latest")).strip() else ""
            if not latest:
                add("agh_version", "info", f"AdGuard Home {have} (couldn't look up the latest release)", vcmd, "slow", card="adguard")
            elif have == latest:
                add("agh_version", "ok", f"AdGuard Home {have} is the latest release", vcmd, "slow", card="adguard")
            else:
                add("agh_version", "warn", f"AdGuard Home {have} installed, {latest} released: update it (Part 8.11)",
                    vcmd, "slow", card="adguard")

    # -- Traffic, fail2ban, SSH keys: INFO lines
    if f.get("vnstat_m") is not None:
        env_f = f.get("monitor_env") or {}
        cap = env_f.get("TRAFFIC_CAP_GB") or "unknown"
        wan = wan_iface(out(f.get("route_default")))
        add("traffic", "info", f"traffic on {wan}, last 2 months (allowance: {cap} GB):", f"vnstat -i {wan} -m 2", card="traffic")
    if f.get("fail2ban") is not None:
        rows = [(k, v) for k, v in parse_fail2ban(out(f.get("fail2ban"))) if re.search("Currently banned|Total banned", k)]
        add("fail2ban", "info", "fail2ban sshd: " + "".join(f"{k} {v}  " for k, v in rows), "fail2ban-client status sshd", card="security")
    add("ssh_keys", "info", f"{f.get('ssh_keys', 0)} SSH key(s) authorized (should equal the devices you manage the server from)",
        "grep -cE '^(ssh-|ecdsa-|sk-)' /root/.ssh/authorized_keys", card="security")
    return L


@dataclass(frozen=True)
class MacFacts:
    mac_ip: str | None
    server_ip: str | None       # from the slow tier: the server's own curl ifconfig.me
    backups: list[tuple[str, float]]
    age_key: bool
    age_version: str | None
    now: float
    tunnel_up: bool = True      # False: the script would see the home IP and fail to reach the server
    files_read: bool = True     # False until the hub has looked at ~/vpn-backups and the age key once


def mac_lines(m: MacFacts) -> list[Line]:
    L: list[Line] = []

    def add(id: str, level: Level, text: str, cmd: str, card: str) -> None:
        L.append(Line(id, level, text, cmd, "mac", "mac", card))

    ip_cmd = "curl -4 -s https://ifconfig.me   # on the Mac and on the server"
    if m.mac_ip and m.mac_ip == m.server_ip:
        add("exit_ip", "ok", f"the Mac's traffic leaves via the server ({m.mac_ip})", ip_cmd, "exit")
    elif m.tunnel_up and (m.mac_ip is None or m.server_ip is None):
        # Not checked yet (start-up, or the first slow check is still running): no verdict, not a WARN.
        L.append(Line("exit_ip", "pending", "exit IP: not compared yet (Mac and server each ask ifconfig.me)",
                      ip_cmd, "mac", "mac", "exit"))
    else:
        add("exit_ip", "warn", f"Mac's public IP is '{m.mac_ip or ''}', the server's is '{m.server_ip or ''}' (tunnel off, or a split tunnel?)",
            ip_cmd, "exit")
    out_dir = str(config.BACKUP_DIR)
    b_cmd = f"ls -t ~/vpn-backups/{config.BACKUP_GLOB} | head -1"
    if not m.files_read:
        L.append(Line("backup", "pending", "backup: not looked at yet", b_cmd, "mac", "mac", "backup"))
        L.append(Line("age_key", "pending", "age key: not looked at yet", "test -f ~/.config/age/vpn-backup.key", "mac", "mac", "backup"))
        return L
    if not m.backups:
        add("backup", "warn", f"no backup in {out_dir} (run backup.sh)", b_cmd, "backup")
    else:
        name, mtime = max(m.backups, key=lambda b: b[1])
        days = int((m.now - int(mtime)) // 86400)
        if days <= config.BACKUP_MAX_DAYS:
            add("backup", "ok", f"newest backup is {days} day(s) old ({len(m.backups)} in {out_dir}): {name}", b_cmd, "backup")
        else:
            add("backup", "warn", f"newest backup is {days} days old (run backup.sh)", b_cmd, "backup")
    key = str(config.AGE_KEY)
    if m.age_key:
        add("age_key", "ok", f"age key present ({key}), {m.age_version or 'age NOT installed'}", "test -f ~/.config/age/vpn-backup.key; age --version", "backup")
    else:
        add("age_key", "warn", f"age key {key} missing: restore it from your password manager", "test -f ~/.config/age/vpn-backup.key", "backup")
    return L


SSH_FAILED = Line("ssh", "warn", f"could not run the server checks over 'ssh {config.SSH_HOST}' (tunnel down?)",
                  f"ssh {config.SSH_HOST} true", "server", "status", "")


def report(status: Envelope | None, slow: Envelope | None, reachable: bool | None, mac: MacFacts) -> list[Line]:
    """All lines in script order.

    reachable: True = the last agent call worked; False = it failed or the tunnel is down (the
    script would print only its "could not run" WARN, and so do we); None = not tried yet."""
    lines: list[Line] = []
    if reachable is False:
        lines.append(SSH_FAILED)
    elif status is not None:
        lines += server_lines(status, slow, mac.now)
    return lines + mac_lines(mac)


def warnings(lines: list[Line]) -> int:
    return sum(l.level == "warn" for l in lines)


PREFIX = {"ok": "OK    ", "warn": "WARN  ", "info": "INFO  ", "pending": "....  "}


def as_text(hdr: str, lines: list[Line]) -> list[str]:
    """Render like the script (without its indented detail rows), for the parity diff."""
    server = [PREFIX[l.level] + l.text for l in lines if l.section == "server"]
    mac = [PREFIX[l.level] + l.text for l in lines if l.section == "mac"]
    return [hdr, *server, "== Mac", *mac, f"== {warnings(lines)} warning(s)"]
