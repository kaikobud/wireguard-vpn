"""The only way the panel runs anything: a registry of fixed, named commands.

Why a registry: the panel is effectively root on the server. If no code path ever builds a shell
string from input (HTTP, query params, AdGuard data), there is nothing to inject into. Callers pass
a *name*; the argv is fixed here. Nothing uses shell=True.

Remote commands go through one shared SSH connection (ControlMaster) so a 10 s poll costs one
exec channel, not a full SSH handshake + a new sshd log line each time.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol

from . import config


@dataclass(frozen=True)
class CommandResult:
    name: str
    rc: int                 # -1 = timeout, -2 = could not start
    stdout: str
    stderr: str
    seconds: float

    @property
    def ok(self) -> bool:
        return self.rc == 0


# Mac-local commands: name -> (argv, timeout seconds)
LOCAL: dict[str, tuple[tuple[str, ...], float]] = {
    "tunnel_status": (("/usr/sbin/scutil", "--nc", "status", config.TUNNEL), 3),
    "tunnel_start": (("/usr/sbin/scutil", "--nc", "start", config.TUNNEL), 5),
    "ping_server": (("/sbin/ping", "-c", "1", "-t", "2", config.SERVER_WG_IP), 4),
    # All interfaces with byte counters; the parser picks the tunnel's utunN (no parameter needed).
    "iface_counters": (("/usr/sbin/netstat", "-i", "-b", "-n"), 3),
    "exit_ip": (("/usr/bin/curl", "-4", "-s", "-m", "8", "https://ifconfig.me"), 10),
    "age_version": (("/opt/homebrew/bin/age", "--version"), 3),
    # AdGuard Home login. Without -w `security` prints only the item's attributes (we take
    # the account name); with -w only the password. Its stdout is never logged or put in a snapshot.
    # The item was created by /usr/bin/security, so reading it with the same tool needs no prompt.
    "keychain_agh_account": (("/usr/bin/security", "find-generic-password", "-s", "vpnpanel-adguard"), 5),
    "keychain_agh_password": (("/usr/bin/security", "find-generic-password", "-s", "vpnpanel-adguard", "-w"), 5),
    # Healthchecks.io read-only API key: read right before each request, never kept.
    "keychain_hc_key": (("/usr/bin/security", "find-generic-password", "-s", "vpnpanel-healthchecks", "-w"), 5),
}

# Server commands: name -> (fixed remote command, timeout seconds). All read-only: the agent
# (panel/server/vpnpanel-agent, installed in /usr/local/sbin) runs a fixed list of commands per tier
# and prints JSON. The timeouts include the SSH round trip through the tunnel (~90 ms) and, for
# status, fail2ban-client's ~100 ms Python start-up; slow waits for apt and two outside curls.
AGENT = "/usr/local/sbin/vpnpanel-agent"
REMOTE: dict[str, tuple[str, float]] = {
    "agent_live": (f"{AGENT} live", 12),
    "agent_status": (f"{AGENT} status", 20),
    "agent_slow": (f"{AGENT} slow", 75),
}

# -- Jobs: commands whose output is streamed line by line into a job's log -------------
# Still fixed strings, still no parameters. The server-side ones are the guide's commands (Part 6.3, 8.11),
# started as `systemd-run` units so they finish even when SSH (which runs through the tunnel) drops.
# One difference from Part 6.3: no `--wait`. The panel doesn't hold an SSH session open for
# the result; it follows the unit's journal (`*_follow`) and reads the result systemd logs at the end,
# so it can re-attach after a dropped connection and still get the verdict.
REPO_DIR = config.PANEL_DIR.parent
COURSE_SERVER = REPO_DIR / "server"          # the guide's scripts: monthly-check.sh, backup.sh

APT_UNIT = "apt-monthly"            # same unit name as Part 6.3: `journalctl -u apt-monthly` works for both
AGH_UNIT = "agh-update"
UPGRADE_CMD = (
    f"systemd-run --collect --unit={APT_UNIT} --setenv=DEBIAN_FRONTEND=noninteractive --setenv=NEEDRESTART_MODE=a "
    "sh -c \"apt-get update && apt-get -y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef "
    "-o Dpkg::Options::=--force-confold full-upgrade && apt-get -y -o DPkg::Lock::Timeout=600 autoremove --purge\""
)
# Part 8.11 joins these with `;`; here `&&`, so the unit fails (and the job says so) if any step fails.
AGH_UPDATE_CMD = (
    f"systemd-run --collect --unit={AGH_UNIT} sh -c \"/opt/AdGuardHome/AdGuardHome --update && sleep 5 && "
    "/opt/AdGuardHome/AdGuardHome --version && systemctl is-active AdGuardHome\""
)
# `-n 500` + the invocation ID filter in jobs.py: lines written between start and follow aren't lost,
# and lines from an earlier run of the same unit are ignored.
_FOLLOW = "journalctl -u {unit} -f -o json -n 500 --no-pager"
BOOT_SERVICES = ("wg-quick@wg0", "wg-healthcheck.timer", "wg-traffic-check.timer", "AdGuardHome")

STREAM_LOCAL: dict[str, tuple[tuple[str, ...], float]] = {
    "monthly_check": ((str(COURSE_SERVER / "monthly-check.sh"), config.SSH_HOST), 240),
    "backup": ((str(COURSE_SERVER / "backup.sh"), config.SSH_HOST), 300),
    # Speed test. -c = JSON on stdout at the end; -M 40 caps the run (a normal one takes
    # ~33 s). -M didn't stop a run that couldn't start (seen with a bad -I interface: silent past
    # 40 s), so the 75 s here is the real limit.
    "speedtest": (("/usr/bin/networkQuality", "-c", "-M", "40"), 75),
}
STREAM_REMOTE: dict[str, tuple[str, float]] = {
    "upgrade_start": (UPGRADE_CMD, 30),
    "upgrade_follow": (_FOLLOW.format(unit=APT_UNIT), 3600),
    "agh_update_start": (AGH_UPDATE_CMD, 30),
    "agh_update_follow": (_FOLLOW.format(unit=AGH_UNIT), 900),
}
# Short job steps (normal run(), output parsed afterwards).
REMOTE.update({
    "boot_id": ("cat /proc/sys/kernel/random/boot_id; uptime -s", 12),
    # A 3 s timer instead of a bare `systemctl reboot`: the SSH command returns cleanly before the
    # machine goes down, so "the reboot was scheduled" and "the server went away" are two facts.
    "reboot_schedule": ("systemd-run --collect --on-active=3 --unit=vpnpanel-reboot systemctl reboot", 15),
    "boot_services": (f"systemctl is-active {' '.join(BOOT_SERVICES)}", 12),
})

# A minimal, predictable environment: LANG=C so output formats don't change with the Mac's locale.
_ENV = {
    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
    "HOME": str(Path.home()),
    "LANG": "C",
    "LC_ALL": "C",
}

_CONTROL_PATH = config.RUN_DIR / "ssh-cm"
_SSH_BASE = (
    "/usr/bin/ssh",
    "-o", "BatchMode=yes",              # never prompt: a prompt would hang a background thread
    "-o", "ConnectTimeout=5",
    "-o", "ServerAliveInterval=5",      # notice a dead tunnel within ~10 s instead of TCP's minutes
    "-o", "ServerAliveCountMax=2",
    "-o", f"ControlPath={_CONTROL_PATH}",
)


def as_root(remote: str) -> str:
    """Every server command runs as root. `sudo -n sh -c '<cmd>'` works both when the SSH user is root
    (sudo is a no-op) and for a non-root user with passwordless sudo, like the guide's own scripts
    (`ssh vpn 'sudo ...'`). -n = never prompt: with BatchMode a password prompt would only hang, so a
    user that needs a password gets a clear "a password is required" error instead. The command is a
    fixed string from the registry above; shlex.quote keeps it one argument to `sh -c`."""
    return f"sudo -n sh -c {shlex.quote(remote)}"


class Runner(Protocol):
    def run(self, name: str) -> CommandResult: ...


# on_line gets each output line (stdout and stderr merged, newline stripped) and returns True to stop
# early (e.g. the journal follower saw the unit's final message): the process is then terminated.
OnLine = Callable[[str], bool | None]
STOPPED = -3                # rc when on_line asked to stop


def _stream(name: str, argv: tuple[str, ...], timeout: float, on_line: OnLine,
            cwd: Path | None = None, cancel: threading.Event | None = None) -> int:
    """Run argv, hand every line to on_line as it arrives. Returns the exit code, -1 on timeout,
    -2 if it couldn't start, STOPPED if on_line (or cancel) ended it."""
    try:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             env=_ENV, cwd=cwd, text=True, encoding="utf-8", errors="replace", bufsize=1)
    except OSError as e:
        on_line(f"[{name}] could not start: {e}")
        return -2
    state = {"why": ""}

    def kill(why: str) -> None:
        if p.poll() is None:
            state["why"] = state["why"] or why
            p.terminate()
    timer = threading.Timer(timeout, kill, args=("timeout",))
    timer.daemon = True
    timer.start()
    if cancel is not None:          # lets the job runner stop a follower from another thread
        def watch() -> None:
            while p.poll() is None:
                if cancel.wait(0.5):
                    kill("stopped")
                    return
        threading.Thread(target=watch, daemon=True).start()
    try:
        assert p.stdout is not None
        for raw in p.stdout:
            if on_line(raw.rstrip("\n")):
                kill("stopped")
                break
    finally:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        timer.cancel()
    if state["why"] == "timeout":
        on_line(f"[{name}] timeout after {timeout:.0f} s")
        return -1
    if state["why"] == "stopped":
        return STOPPED
    return p.returncode


def _exec(name: str, argv: tuple[str, ...], timeout: float) -> CommandResult:
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=_ENV,
                           stdin=subprocess.DEVNULL)
        return CommandResult(name, p.returncode, p.stdout, p.stderr, time.monotonic() - t0)
    except subprocess.TimeoutExpired:
        return CommandResult(name, -1, "", f"timeout after {timeout}s", time.monotonic() - t0)
    except OSError as e:
        return CommandResult(name, -2, "", str(e), time.monotonic() - t0)


class LocalRunner:
    """Runs registry commands for real: locally, or on the server over the shared SSH master."""

    def __init__(self) -> None:
        config.RUN_DIR.mkdir(mode=0o700, exist_ok=True)
        os.chmod(config.RUN_DIR, 0o700)

    def run(self, name: str) -> CommandResult:
        if name in LOCAL:
            argv, timeout = LOCAL[name]
            return _exec(name, argv, timeout)
        if name in REMOTE:
            remote, timeout = REMOTE[name]
            self._ensure_master()
            # ControlMaster=no: use the master if it's there, else connect directly. Never become a
            # master here (see _ensure_master for why).
            return _exec(name, (*_SSH_BASE, "-o", "ControlMaster=no", config.SSH_HOST, as_root(remote)), timeout)
        raise KeyError(f"unknown command: {name}")   # programming error, not user input

    def stream(self, name: str, on_line: OnLine, cancel: threading.Event | None = None) -> int:
        """Like run(), but for the job registry: output arrives line by line while it runs."""
        if name in STREAM_LOCAL:
            argv, timeout = STREAM_LOCAL[name]
            # cwd = the repo, so the scripts' relative defaults (and their output paths) match a
            # manual run from the repository folder.
            return _stream(name, argv, timeout, on_line, cwd=REPO_DIR, cancel=cancel)
        if name in STREAM_REMOTE:
            remote, timeout = STREAM_REMOTE[name]
            self._ensure_master()
            return _stream(name, (*_SSH_BASE, "-o", "ControlMaster=no", config.SSH_HOST, as_root(remote)), timeout, on_line,
                           cancel=cancel)
        raise KeyError(f"unknown stream command: {name}")

    def _ensure_master(self) -> None:
        """Start the shared connection explicitly, with stdio on /dev/null.

        If a normal `ssh -o ControlMaster=auto -o ControlPersist=60 host cmd` becomes the master,
        the backgrounded master inherits our stdout pipe, and subprocess.run() waits for EOF until
        the master exits 60 s later. `ssh -fNM` with /dev/null stdio avoids that.
        """
        check = (*_SSH_BASE, "-O", "check", config.SSH_HOST)
        try:
            if subprocess.run(check, capture_output=True, env=_ENV, timeout=5).returncode == 0:
                return
            subprocess.run(
                (*_SSH_BASE, "-f", "-N", "-M", "-o", "ControlPersist=60", config.SSH_HOST),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=_ENV, timeout=10,
            )
        except (subprocess.TimeoutExpired, OSError):
            pass    # the command itself will then fail (or connect directly) and report why

    def close(self) -> None:
        """Stop the master on shutdown (it would also exit by itself 60 s after last use)."""
        try:
            subprocess.run((*_SSH_BASE, "-O", "exit", config.SSH_HOST), capture_output=True, env=_ENV, timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            pass
