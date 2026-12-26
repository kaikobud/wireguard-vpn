"""Job runner: actions that change something or take a while, with a live log.

How a job runs, and why:
- **Plan, then start.** POST /api/job/plan returns a plan that says exactly what will happen (steps,
  the commands, the files a prune will delete) under a random single-use id; POST /api/job/start
  with that id runs *that* plan. What I confirmed in the dialog is what runs, even if the backup
  folder changed in between, and a forged "start" without a fresh plan does nothing. Plans expire
  after PLAN_TTL_S.
- **One job at a time.** An upgrade and a reboot must never overlap; a second start is refused.
- **Server jobs are systemd units.** upgrade and AdGuard update run as `systemd-run --collect` units
  (commands.py). The panel follows the unit's journal and stops at the message systemd itself logs
  when the unit ends (MESSAGE_ID below): structured data, not scraped text. If SSH drops (it runs
  through the tunnel), the unit keeps going and the panel re-attaches; the cursor set dedupes lines.
- **Every job ends with a verified result**, not "the command returned 0": the backup is listed and
  checked for its key files, the upgrade re-reads the update and reboot facts, the reboot proves a
  new boot ID and checks the services.
- **Audit log:** one line when a job starts, one when it ends. Never output, never secrets.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from . import audit, commands, config, serverfacts, speedtest
from .sources import Source

PLAN_TTL_S = 120
MAX_LINES = 4000            # per job; an apt run is ~30-300 lines, so this is only a safety cap
KEEP_JOBS = 8
FOLLOW_GIVE_UP_S = 3600     # stop re-attaching to a unit after this long (apt has a 10 min lock timeout)

# systemd's catalog message IDs (verified on the server with two throwaway units, see fixtures).
MSG_UNIT_OK = "7ad2d189f7e94e70a38c781354912448"        # "<unit>: Deactivated successfully."
MSG_UNIT_FAILED = "d9b373ed55a64feb8242e02dbe79a49c"    # "<unit>: Failed with result 'exit-code'." + UNIT_RESULT
MSG_PROC_EXIT = "98e322203f7a4ed290d09fe03c09fe15"      # "Main process exited, code=exited, status=3" + EXIT_STATUS

BACKUP_NAME = config.BACKUP_NAME
# A backup that lacks any of these is not one I could rebuild the server from.
REQUIRED_BACKUP_ENTRIES = ("etc/wireguard/wg0.conf", "etc/iptables/rules.v4", "etc/wg-monitor.env",
                           "opt/AdGuardHome/AdGuardHome.yaml", "usr/local/sbin/vpnpanel-agent")

Tier = Literal["read", "risky"]
State = Literal["running", "ok", "warn", "failed"]


# =================================================================================================
# Pure parsers (unit-tested against real captures in tests/fixtures)
# =================================================================================================
_MASKS = (
    (re.compile(r"\b(PrivateKey|PresharedKey)\s*=\s*\S+"), r"\1 = (hidden)"),
    (re.compile(r"(hc-ping\.com/)[\w-]+(/[\w-]+)?"), r"\1(hidden)"),     # Healthchecks ping URLs = secrets
)


def mask(text: str) -> str:
    """Defense in depth: none of the job commands should print a key or a ping URL, but if one ever
    does, it must not reach the browser."""
    for rx, rep in _MASKS:
        text = rx.sub(rep, text)
    return text


@dataclass(frozen=True)
class StartedUnit:
    unit: str
    invocation: str


_RUNNING = re.compile(r"Running as unit: (\S+?);\s*invocation ID: ([0-9a-f]{32})")


def parse_started_unit(text: str) -> StartedUnit | None:
    """`systemd-run` (systemd 255) prints 'Running as unit: X.service; invocation ID: <32 hex>'."""
    m = _RUNNING.search(text)
    return StartedUnit(m.group(1), m.group(2)) if m else None


def journal_message(v: Any) -> str:
    """journalctl -o json gives MESSAGE as a string, or as a list of byte values when it contains
    control characters: dpkg's '(Reading database ... 5%\\r...' progress is one such line. Show it
    the way a terminal would: the text after the last carriage return."""
    if isinstance(v, list):
        try:
            v = bytes(int(b) & 0xFF for b in v).decode("utf-8", errors="replace")
        except (TypeError, ValueError):
            return ""
    if not isinstance(v, str):
        return ""
    if "\r" in v:
        v = next((part for part in reversed(v.split("\r")) if part.strip()), "")
    return v


@dataclass(frozen=True)
class JournalEntry:
    cursor: str
    text: str
    own: bool                   # written by the unit's process (True) or by systemd about it (False)
    end: Literal["ok", "failed"] | None = None
    result: str = ""            # UNIT_RESULT on failure, e.g. 'exit-code'
    exit_status: str = ""       # EXIT_STATUS of the main process, when systemd logs it


def parse_journal_line(line: str, invocation: str) -> JournalEntry | None:
    """One `journalctl -o json` line -> entry, or None if it isn't JSON or belongs to another run
    of the unit. The unit's own output carries _SYSTEMD_INVOCATION_ID, PID 1's messages about it
    carry INVOCATION_ID: both equal the ID systemd-run printed."""
    try:
        d = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(d, dict):
        return None
    own = d.get("_SYSTEMD_INVOCATION_ID") == invocation
    if not own and d.get("INVOCATION_ID") != invocation:
        return None
    mid = d.get("MESSAGE_ID")
    end: Literal["ok", "failed"] | None = None
    if not own and mid == MSG_UNIT_OK:
        end = "ok"
    elif not own and mid == MSG_UNIT_FAILED:
        end = "failed"
    return JournalEntry(str(d.get("__CURSOR", "")), journal_message(d.get("MESSAGE")), own, end,
                        str(d.get("UNIT_RESULT", "")), str(d.get("EXIT_STATUS", "")) if mid == MSG_PROC_EXIT else "")


_WARNINGS = re.compile(r"^== (\d+) warning\(s\)\s*$")


def parse_monthly_summary(lines: list[str]) -> int | None:
    """monthly-check.sh ends with '== N warning(s)'."""
    for line in reversed(lines):
        m = _WARNINGS.match(line.strip())
        if m:
            return int(m.group(1))
    return None


@dataclass(frozen=True)
class BackupOutput:
    name: str | None            # file name of the new backup
    entries: list[str]          # tar listing (paths), printed after decrypting: proof it decrypts


def parse_backup_output(lines: list[str]) -> BackupOutput:
    """backup.sh prints 'Encrypted backup saved: <path>', then 'Contents:' and the tar listing
    (and 'backup.sh: skipping ...' notes on stderr, merged in here)."""
    name, entries, listing = None, [], False
    for line in lines:
        if line.startswith("Encrypted backup saved: "):
            name = line.rsplit("/", 1)[-1].strip()
        elif line.strip() == "Contents:":
            listing = True
        elif listing and line and not line.startswith(("backup.sh:", "[")):
            entries.append(line.strip())
    return BackupOutput(name, entries)


def missing_entries(entries: list[str]) -> list[str]:
    have = {e.rstrip("/") for e in entries}
    return [r for r in REQUIRED_BACKUP_ENTRIES if r not in have]


_BOOT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def parse_boot_id(text: str) -> tuple[str, str] | None:
    """`cat /proc/sys/kernel/random/boot_id; uptime -s` -> (boot id, boot time). A new boot ID is
    the proof that the machine really restarted (not just a network blip)."""
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    if len(lines) >= 2 and _BOOT_ID.match(lines[0]):
        return lines[0], lines[1]
    return None


def parse_is_active(text: str, units: tuple[str, ...]) -> dict[str, str]:
    """`systemctl is-active a b c` prints one state per unit, in order."""
    states = [l.strip() for l in text.splitlines() if l.strip()]
    return {u: (states[i] if i < len(states) else "unknown") for i, u in enumerate(units)}


# =================================================================================================
# Plans and jobs
# =================================================================================================
class JobError(Exception):
    """A precondition or a step failed: the message is shown to me as is."""


@dataclass
class Plan:
    id: str
    kind: str
    title: str
    tier: Tier
    button: str                 # the confirm button names the action ("Reboot the server"), never "OK"
    what: list[str]             # what will happen, in order, in plain words
    commands: list[str]         # the exact commands, so the dialog teaches as well as asks
    notes: list[str]            # side effects worth knowing (internet gap, DNS blip)
    created: float
    data: dict[str, Any] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "title": self.title, "tier": self.tier, "button": self.button,
                "what": self.what, "commands": self.commands, "notes": self.notes, "ttl_s": PLAN_TTL_S}


@dataclass
class Step:
    label: str
    state: str = "wait"         # wait | run | ok | warn | fail | skip
    detail: str = ""


class Job:
    def __init__(self, plan: Plan, steps: list[str], clock: Callable[[], float]) -> None:
        self.id = secrets.token_hex(6)
        self.kind, self.title, self.tier, self.plan = plan.kind, plan.title, plan.tier, plan
        self.clock = clock
        self.started = clock()
        self.ended: float | None = None
        self.state: State = "running"
        self.result = ""
        self.steps = [Step(s) for s in steps]
        self.progress: dict[str, Any] | None = None      # reboot: phase + timestamps for the countdown
        self.lines: list[dict[str, Any]] = []
        self.dropped = 0
        self.version = 0                                  # bumps on every step/state/progress change
        self.cv = threading.Condition()
        self._cur = -1

    # -- log + steps (called from the job thread) ----------------------------------------------
    def log(self, text: str, k: str = "out") -> None:
        """k: out = command output, sys = the panel's own narration, err = a problem, ok/warn = a verdict."""
        with self.cv:
            seq = len(self.lines) + self.dropped + 1
            if len(self.lines) >= MAX_LINES:
                self.lines.pop(0)
                self.dropped += 1
            self.lines.append({"seq": seq, "t": round(self.clock() - self.started, 1), "k": k, "text": mask(text)[:2000]})
            self.cv.notify_all()

    def step(self, i: int) -> None:
        with self.cv:
            self._cur = i
            self.steps[i].state = "run"
            self.version += 1
            self.cv.notify_all()
        self.log(f"▸ {self.steps[i].label}", "sys")

    def done_step(self, state: str = "ok", detail: str = "") -> None:
        with self.cv:
            if self._cur >= 0:
                self.steps[self._cur].state, self.steps[self._cur].detail = state, detail
            self.version += 1
            self.cv.notify_all()

    def set_progress(self, **kw: Any) -> None:
        with self.cv:
            self.progress = {**(self.progress or {}), **kw}
            self.version += 1
            self.cv.notify_all()

    def finish(self, state: State, result: str) -> None:
        with self.cv:
            if state == "failed" and 0 <= self._cur < len(self.steps) and self.steps[self._cur].state == "run":
                self.steps[self._cur].state = "fail"
            for s in self.steps:
                if s.state == "wait":
                    s.state = "skip"
            self.state, self.result, self.ended = state, result, self.clock()
            self.version += 1
            self.cv.notify_all()
        self.log(result, {"ok": "ok", "failed": "err"}.get(state, "warn"))

    # -- reading (HTTP threads) -----------------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        with self.cv:
            return {"id": self.id, "kind": self.kind, "title": self.title, "tier": self.tier, "state": self.state,
                    "result": self.result, "started": self.started, "ended": self.ended,
                    "steps": [s.__dict__.copy() for s in self.steps], "progress": dict(self.progress) if self.progress else None,
                    "lines": len(self.lines) + self.dropped}

    def wait(self, after_seq: int, version: int, timeout: float) -> tuple[list[dict[str, Any]], int, bool]:
        """Lines after `after_seq`, the current version, and whether the job is over. Blocks until
        something new happens or timeout (the SSE handler then sends a keepalive)."""
        def news() -> bool:
            last = self.lines[-1]["seq"] if self.lines else 0
            return last > after_seq or self.version != version or self.state != "running"
        with self.cv:
            self.cv.wait_for(news, timeout)
            return [l for l in self.lines if l["seq"] > after_seq], self.version, self.state != "running"


@dataclass(frozen=True)
class Kind:
    title: str
    tier: Tier
    steps: tuple[str, ...]
    needs_server: bool = True       # needs the tunnel up (refused in plan() otherwise)
    refresh_after: bool = True      # re-read the server facts when it ends (pointless after a speed test)


KINDS: dict[str, Kind] = {
    "monthly-check": Kind("Monthly check", "read", ("Run monthly-check.sh vpn", "Compare with the panel")),
    "backup": Kind("Backup + keep newest", "risky", ("Create encrypted backup", "Verify it decrypts and is complete",
                                                     "Delete older backups")),
    "upgrade": Kind("Monthly full-upgrade", "risky", ("Start apt-monthly on the server", "Follow the upgrade log",
                                                      "Re-check updates and reboot flag")),
    "reboot": Kind("Reboot server", "risky", ("Record boot ID", "Schedule reboot in 3 s", "Wait for it to go down",
                                              "Wait for it to come back", "SSH back, new boot ID", "Services active")),
    "agh-update": Kind("AdGuard Home update", "risky", ("Read current version", "Create encrypted backup",
                                                        "Verify it decrypts and is complete", "Start agh-update on the server",
                                                        "Follow the update log", "Verify version and service")),
    "speedtest": Kind("Speed test", "read", ("Measure through the tunnel", "Check the result"), refresh_after=False),
}


class JobRunner:
    """Owns plans and jobs. The HTTP layer only calls plan(), start(), get() and snapshot()."""

    def __init__(self, source: Source, hub: Any, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.source, self.hub, self.clock, self.sleep = source, hub, clock, sleep
        self._lock = threading.Lock()
        self._plans: dict[str, Plan] = {}
        self._jobs: dict[str, Job] = {}            # insertion order = start order
        self._running: Job | None = None

    # -- planning -------------------------------------------------------------------------------
    def plan(self, kind: str) -> Plan:
        k = KINDS.get(kind)
        if k is None:
            raise ValueError(f"unknown job: {kind!r}")
        with self._lock:
            if self._running:
                raise JobError(f"'{self._running.title}' is still running; one job at a time")
            now = self.clock()
            self._plans = {i: p for i, p in self._plans.items() if now - p.created < PLAN_TTL_S}
        snap = self.hub.snapshot()
        if k.needs_server and not snap["tunnel"]["connected"]:
            raise JobError(f"the tunnel is down: connect {config.TUNNEL} first")
        p = getattr(self, f"_plan_{kind.replace('-', '_')}")(Plan(secrets.token_urlsafe(12), kind, k.title, k.tier, "", [], [], [], self.clock()), snap)
        with self._lock:
            self._plans[p.id] = p
        return p

    def _plan_monthly_check(self, p: Plan, snap: dict[str, Any]) -> Plan:
        p.button = "Run check"
        p.what = ["Run the read-only health report on the Mac, exactly as in Part 6.3 of the guide.",
                  "Compare its warning count with the panel's own health list."]
        p.commands = [f"./server/monthly-check.sh {config.SSH_HOST}"]
        p.notes = ["Changes nothing. Asks GitHub and ifconfig.me once, and sends two test queries through AdGuard Home."]
        return p

    def _plan_backup(self, p: Plan, snap: dict[str, Any]) -> Plan:
        old = sorted((n for n, _ in self.source.backups() if BACKUP_NAME.fullmatch(n)))
        p.data["delete"] = old
        p.button = f"Back up and delete {len(old)} old" if old else "Back up"
        p.what = ["Pull the server's config over SSH and save it age-encrypted in ~/vpn-backups.",
                  f"Check the new file decrypts and contains {', '.join(e.rsplit('/', 1)[-1] for e in REQUIRED_BACKUP_ENTRIES)}.",
                  (f"Only then delete: {', '.join(old)}." if old else "No older backup to delete.")]
        p.commands = [f"./server/backup.sh {config.SSH_HOST}"] + ([f"rm ~/vpn-backups/{n}" for n in old])
        p.notes = ["If the new backup fails or looks incomplete, nothing is deleted."]
        return p

    def _plan_upgrade(self, p: Plan, snap: dict[str, Any]) -> Plan:
        up = ((snap["server"].get("slow") or {}).get("updates") or {})
        n = up.get("total")
        p.button = "Start upgrade"
        p.what = [f"Start {commands.APT_UNIT} on the server: apt-get update, full-upgrade, autoremove --purge "
                  f"({'nothing pending as of the last check' if n == 0 else f'{n} package(s) pending' if n else 'pending count unknown'}).",
                  "Stream its log here. It runs as a systemd unit, so it finishes even if SSH drops.",
                  "Re-read the update count and the reboot flag when it ends."]
        p.commands = [commands.UPGRADE_CMD, f"journalctl -u {commands.APT_UNIT} -f -o json"]
        p.notes = ["Same command as Part 6.3, minus --wait (the panel follows the journal instead).",
                   "needrestart (NEEDRESTART_MODE=a) may restart services that use upgraded libraries.",
                   "--force-confold keeps your edited config files."]
        return p

    def _plan_reboot(self, p: Plan, snap: dict[str, Any]) -> Plan:
        st = snap["server"].get("status") or {}
        rb = st.get("reboot") or {}
        p.button = "Reboot the server"
        p.what = ["Record the server's boot ID.",
                  "Schedule systemctl reboot on the server in 3 seconds.",
                  "Wait for it to go down and come back (up to 5 minutes), then check the boot ID changed and "
                  f"{', '.join(commands.BOOT_SERVICES)} are active."]
        p.commands = [commands.REMOTE["boot_id"][0], commands.REMOTE["reboot_schedule"][0], "ping -c 1 -t 2 10.8.0.1   (every 2 s)",
                      commands.REMOTE["boot_services"][0]]
        p.notes = ["This Mac has no internet for about a minute (full tunnel).",
                   ("A reboot is pending: " + " ".join(rb.get("pkgs") or [])) if rb.get("required") else "No reboot is pending right now."]
        return p

    def _plan_agh_update(self, p: Plan, snap: dict[str, Any]) -> Plan:
        # AdGuard's own update check first; the agent's facts (installed binary, GitHub's latest
        # release) when the AdGuard API isn't available (login missing, or not polled yet).
        a = snap.get("adguard") or {}
        srv = snap["server"]
        cur = (a.get("status") or {}).get("version") or ((srv.get("status") or {}).get("agh") or {}).get("version") or "?"
        latest = (srv.get("slow") or {}).get("agh_latest")
        new = a.get("update") or (latest if latest and latest != cur else None)
        newer = bool(new)
        p.button = "Back up and update" if newer else "Back up and check"
        p.what = ["Back up the server (same as the backup job, without deleting anything).",
                  f"Run AdGuard Home's own updater in a systemd unit: {cur} → {new if newer else f'{cur} (no newer version known: it will check and change nothing)'}.",
                  "Check the version and that AdGuardHome is active."]
        p.commands = [f"./server/backup.sh {config.SSH_HOST}", commands.AGH_UPDATE_CMD, f"journalctl -u {commands.AGH_UNIT} -f -o json"]
        p.notes = ["DNS stops for a few seconds while it restarts (only if there is an update).",
                   "Read the release notes first: github.com/AdguardTeam/AdGuardHome/releases",
                   "The pre-update backup is kept next to the older ones; the Backup job keeps only the newest."]
        return p

    def _plan_speedtest(self, p: Plan, snap: dict[str, Any]) -> Plan:
        p.button = "Run speed test"
        p.what = ["Run macOS networkQuality: full download + upload load to Apple's nearest edge through the tunnel, "
                  "until the numbers settle (19-33 s so far).",
                  "Show capacity, idle latency and latency under load, and keep the numbers for the trend."]
        p.commands = [" ".join(commands.STREAM_LOCAL["speedtest"][0])]
        p.notes = ["Uses 140-240 MB (measured), which crosses the server's eth0 twice: under 0.05% of a 1 TB month.",
                   "Fills the link while it runs: other downloads get slow for that half minute."]
        return p

    # -- running --------------------------------------------------------------------------------
    def start(self, plan_id: str) -> Job:
        with self._lock:
            p = self._plans.pop(plan_id, None)            # single use, even if it fails below
            if p is None or self.clock() - p.created >= PLAN_TTL_S:
                raise JobError("this confirmation expired or was already used: open the action again")
            if self._running:
                raise JobError(f"'{self._running.title}' is still running; one job at a time")
            job = Job(p, list(KINDS[p.kind].steps), self.clock)
            self._running = job
            self._jobs[job.id] = job
            while len(self._jobs) > KEEP_JOBS:
                self._jobs.pop(next(iter(self._jobs)))
        audit.record(f"job {p.kind}", "started", self.source.mode)
        threading.Thread(target=self._run, args=(job,), daemon=True, name=f"job-{p.kind}").start()
        return job

    def _run(self, job: Job) -> None:
        try:
            state, result = getattr(self, f"_job_{job.kind.replace('-', '_')}")(job)
        except JobError as e:
            state, result = "failed", str(e)
        except Exception as e:                            # a bug must still end the job visibly
            state, result = "failed", f"internal error: {e!r}"
        job.finish(state, result)
        with self._lock:
            self._running = None
        audit.record(f"job {job.kind}", f"{state}: {result}"[:200], self.source.mode)
        if KINDS[job.kind].refresh_after:
            self.hub.request_refresh()                    # the cards should show the new state soon

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            jobs = list(self._jobs.values())
            running = self._running
        return {"running": running.summary() if running else None,
                "recent": [j.summary() for j in reversed(jobs)]}

    # -- helpers used by several jobs -------------------------------------------------------------
    def _stream_logged(self, job: Job, name: str, k: str = "out") -> tuple[int, list[str]]:
        lines: list[str] = []

        def on(line: str) -> bool:
            lines.append(line)
            job.log(line, k)
            return False
        return self.source.stream(name, on), lines

    def _backup_steps(self, job: Job, first: int) -> str:
        """Steps `first` (create) and `first+1` (verify). Returns the new file name."""
        job.step(first)
        rc, lines = self._stream_logged(job, "backup")
        out = parse_backup_output(lines)
        if rc != 0 or not out.name:
            raise JobError(f"backup.sh failed (exit {rc}); nothing was deleted")
        job.done_step("ok", out.name)
        job.step(first + 1)
        size = self.source.backup_size(out.name) if BACKUP_NAME.fullmatch(out.name) else None
        if not size:
            raise JobError(f"{out.name} is missing or empty in ~/vpn-backups; nothing was deleted")
        missing = missing_entries(out.entries)
        if missing:
            raise JobError(f"the new backup lacks {', '.join(missing)}; nothing was deleted")
        job.log(f"{out.name}: {size / 1000:.1f} kB, {len(out.entries)} entries, all {len(REQUIRED_BACKUP_ENTRIES)} key files present", "ok")
        job.done_step("ok", f"{len(out.entries)} entries")
        return out.name

    def _follow_unit(self, job: Job, start: str, follow: str, unit: str) -> None:
        """Start a systemd-run unit, then follow its journal until systemd logs its end."""
        rc, lines = self._stream_logged(job, start, "sys")
        started = parse_started_unit("\n".join(lines))
        if rc != 0 or started is None:
            hint = " (is one already running? journalctl -u " + unit + ")" if "already" in " ".join(lines) else ""
            raise JobError(f"could not start {unit}: {(lines or ['no output'])[-1][:160]}{hint}")
        job.done_step("ok", f"invocation {started.invocation[:8]}…")
        job.step(job._cur + 1)
        seen: set[str] = set()
        st: dict[str, Any] = {"end": None, "exit": ""}
        t0 = self.clock()

        def on(line: str) -> bool:
            e = parse_journal_line(line, started.invocation)
            if e is None or (e.cursor and e.cursor in seen):
                return False
            seen.add(e.cursor)
            if e.exit_status:
                st["exit"] = e.exit_status
            job.log(e.text, "out" if e.own else "sys")
            if e.end:
                st["end"] = e
                return True
            return False
        while st["end"] is None:
            rc = self.source.stream(follow, on)
            if st["end"] is not None:
                break
            if self.clock() - t0 > FOLLOW_GIVE_UP_S:
                raise JobError(f"stopped following {unit} after {FOLLOW_GIVE_UP_S // 60} min; check: journalctl -u {unit}")
            job.log(f"lost the journal (exit {rc}); {unit} keeps running on the server. Re-attaching in 5 s…", "err")
            self.sleep(5)
        end: JournalEntry = st["end"]
        if end.end != "ok":
            raise JobError(f"{unit} failed: result '{end.result or '?'}'" + (f", exit status {st['exit']}" if st["exit"] else ""))
        job.done_step("ok", f"{len(seen)} journal lines")

    def _agent(self, tier: str) -> serverfacts.Envelope:
        r = self.source.run(f"agent_{tier}")
        if not r.ok:
            raise JobError(f"agent {tier} failed: {(r.stderr.strip().splitlines() or [f'exit {r.rc}'])[-1][:160]}")
        return serverfacts.parse_envelope(r.stdout, tier)

    def _wait(self, job: Job, what: str, check: Callable[[], bool], timeout: float, every: float) -> float:
        """Poll check() until True; returns seconds waited. Logs a line every ~10 s so the log moves."""
        t0 = self.clock()
        last_note = t0
        while not check():
            now = self.clock()
            if now - t0 > timeout:
                raise JobError(f"{what}: gave up after {timeout:.0f} s")
            if now - last_note >= 10:
                job.log(f"{what}… {now - t0:.0f} s", "sys")
                last_note = now
            self.sleep(every)
        return self.clock() - t0

    # -- the jobs (each returns (state, result)) --------------------------------------------------
    def _job_monthly_check(self, job: Job) -> tuple[State, str]:
        job.step(0)
        rc, lines = self._stream_logged(job, "monthly_check")
        n = parse_monthly_summary(lines)
        if n is None or rc not in (0, 1):
            raise JobError(f"monthly-check.sh didn't finish (exit {rc})")
        job.done_step("ok" if n == 0 else "warn", f"{n} warning(s)")
        job.step(1)
        panel = self.hub.snapshot()["summary"]
        same = panel["warn"] == n
        job.log(f"panel's live health list: {panel['warn']} warning(s), {panel['pending']} pending "
                f"({'same as the script' if same else 'differs: run ./panel/run.sh --parity'})", "sys")
        job.done_step("ok" if same else "warn", "same" if same else "differs")
        return ("ok" if n == 0 else "warn"), f"monthly check: {n} warning(s)"

    def _job_backup(self, job: Job) -> tuple[State, str]:
        new = self._backup_steps(job, 0)
        job.step(2)
        deleted = []
        for name in job.plan.data["delete"]:
            if name == new:
                continue
            try:
                self.source.delete_backup(name)
            except FileNotFoundError:
                job.log(f"{name}: already gone", "sys")
                continue
            except (OSError, ValueError) as e:
                raise JobError(f"could not delete {name}: {e}")
            deleted.append(name)
            job.log(f"deleted {name}", "out")
        left = sorted(n for n, _ in self.source.backups())
        job.done_step("ok", f"{len(deleted)} deleted")
        job.log(f"~/vpn-backups now holds: {', '.join(left)}", "sys")
        return "ok", f"backup {new} verified; {len(deleted)} older deleted"

    def _job_upgrade(self, job: Job) -> tuple[State, str]:
        job.step(0)
        self._follow_unit(job, "upgrade_start", "upgrade_follow", commands.APT_UNIT)
        job.step(2)
        slow = serverfacts.slow_view(self._agent("slow"))
        st = serverfacts.status_view(self._agent("status"), self.clock())
        up, rb = slow["updates"], st["reboot"]
        job.log(f"upgradable now: {up['total']} ({up['security']} security) · reboot required: "
                f"{'yes (' + ' '.join(rb['pkgs']) + ')' if rb['required'] else 'no'}", "sys")
        job.done_step("warn" if up["total"] or rb["required"] else "ok", f"{up['total']} left")
        if rb["required"]:
            return "warn", f"upgrade done; reboot required ({' '.join(rb['pkgs'][:3])}): run the reboot job"
        if up["total"]:
            return "warn", f"upgrade done but {up['total']} package(s) still upgradable (kept back?)"
        return "ok", "upgrade done: nothing left to upgrade, no reboot needed"

    def _job_reboot(self, job: Job) -> tuple[State, str]:
        job.step(0)
        r = self.source.run("boot_id")
        before = parse_boot_id(r.stdout) if r.ok else None
        if before is None:
            raise JobError("couldn't read the boot ID over SSH; not rebooting")
        job.log(f"boot ID {before[0]} · up since {before[1]} UTC", "out")
        job.done_step("ok", before[0][:8])
        job.step(1)
        r = self.source.run("reboot_schedule")
        for line in (r.stdout + r.stderr).splitlines():
            job.log(line, "out")
        if not r.ok:
            raise JobError(f"couldn't schedule the reboot (exit {r.rc})")
        t_reboot = self.clock() + 3
        job.set_progress(phase="scheduled", reboot_at=t_reboot)
        job.done_step("ok", "in 3 s")

        def pings() -> bool:
            return self.source.run("ping_server").ok
        job.step(2)
        self._wait(job, "still answering", lambda: not pings() and not pings(), 90, 1)
        job.set_progress(phase="offline", down_at=self.clock())
        job.done_step("ok", f"down after {self.clock() - t_reboot + 3:.0f} s")
        job.step(3)
        self._wait(job, "no answer from 10.8.0.1", pings, 300, 2)
        back = self.clock() - t_reboot
        job.set_progress(phase="ssh", ping_at=self.clock())
        job.log(f"10.8.0.1 answers again, {back:.0f} s after the reboot started", "ok")
        job.done_step("ok", f"{back:.0f} s")
        job.step(4)
        got: dict[str, Any] = {}

        def ssh_ok() -> bool:
            r = self.source.run("boot_id")
            got["b"] = parse_boot_id(r.stdout) if r.ok else None
            return got["b"] is not None
        self._wait(job, "waiting for SSH", ssh_ok, 120, 3)
        after = got["b"]
        if after[0] == before[0]:
            raise JobError(f"boot ID unchanged ({after[0][:8]}…): the server did not actually reboot")
        job.log(f"new boot ID {after[0]} · up since {after[1]} UTC", "ok")
        job.done_step("ok", after[0][:8])
        job.set_progress(phase="services")
        job.step(5)
        states: dict[str, str] = {}

        def all_active() -> bool:
            states.update(parse_is_active(self.source.run("boot_services").stdout, commands.BOOT_SERVICES))
            return all(v == "active" for v in states.values())
        try:
            self._wait(job, "services starting", all_active, 90, 3)
        finally:
            for u, v in states.items():
                job.log(f"{v:<9} {u}", "out" if v == "active" else "err")
        job.done_step("ok", f"{len(states)}/{len(states)} active")
        job.set_progress(phase="done", done_at=self.clock())
        return "ok", f"rebooted: back in {back:.0f} s, new boot ID, {len(states)}/{len(states)} services active"

    def _job_agh_update(self, job: Job) -> tuple[State, str]:
        job.step(0)
        before = serverfacts.status_view(self._agent("status"), self.clock())["agh"]["version"]
        job.log(f"AdGuard Home {before or '?'}", "out")
        job.done_step("ok", before)
        new = self._backup_steps(job, 1)
        job.step(3)
        self._follow_unit(job, "agh_update_start", "agh_update_follow", commands.AGH_UNIT)
        job.step(5)
        st = serverfacts.status_view(self._agent("status"), self.clock())
        after = st["agh"]["version"]
        svc = next((s for s in st["services"] if s["id"] == "AdGuardHome.service"), {})
        active = svc.get("active") == "active"
        job.log(f"AdGuard Home {after} · service {svc.get('active', '?')}", "ok" if active else "err")
        self.hub.request_agh_refresh()
        if not active:
            raise JobError(f"AdGuardHome is {svc.get('active', '?')} after the update: systemctl status AdGuardHome")
        job.done_step("ok", after)
        if after == before:
            return "ok", f"AdGuard Home {after}: already the newest, nothing changed (backup {new})"
        return "ok", f"AdGuard Home updated {before} → {after}, running (backup {new})"

    def _job_speedtest(self, job: Job) -> tuple[State, str]:
        tunnel_if = self.hub.snapshot()["tunnel"]["interface"]
        job.step(0)
        job.log("networkQuality -c: full load until the numbers settle (~20-35 s). The hero's packets are this test.", "sys")
        out: list[str] = []
        done = threading.Event()
        t0 = time.monotonic()

        def ticker() -> None:              # -c prints nothing until the end: show that it's alive
            while not done.wait(5):
                job.log(f"measuring… {time.monotonic() - t0:.0f} s", "sys")
        threading.Thread(target=ticker, daemon=True, name="speedtest-ticker").start()
        try:
            rc = self.source.stream("speedtest", lambda line: out.append(line))
        finally:
            done.set()
        if rc != 0:
            raise JobError("networkQuality didn't finish: " + ("timeout after 75 s" if rc == -1 else f"exit {rc}"))
        try:
            r = speedtest.parse_networkquality("\n".join(out), self.clock())
        except speedtest.SpeedTestError as e:
            raise JobError(str(e)) from None
        job.done_step("ok", f"{r.seconds:.0f} s")
        job.step(1)
        job.log(f"capacity      ↓ {r.down_mbps:.1f} Mb/s   ↑ {r.up_mbps:.1f} Mb/s", "out")
        job.log(f"latency       idle {r.idle_ms:.0f} ms   under load {r.loaded_ms:.0f} ms  ({r.rpm:.0f} RPM)", "out")
        if r.path_ms is not None and r.self_ms is not None:
            job.log(f"  of which    new connection {r.path_ms:.0f} ms (p90 {r.path_p90_ms:.0f})   "
                    f"inside the loaded connections {r.self_ms:.0f} ms   (medians)", "out")
        job.log(f"data used     {r.bytes_used / 1e6:.0f} MB   via {r.interface} → {r.endpoint}", "out")
        self.source.speed.add(r)
        summary = f"↓ {r.down_mbps:.1f} · ↑ {r.up_mbps:.1f} Mb/s · {r.loaded_ms:.0f} ms under load ({r.idle_ms:.0f} idle)"
        if r.interface != tunnel_if:
            job.done_step("warn", f"via {r.interface}")
            return "warn", f"{summary}, but it ran over {r.interface}, not the tunnel ({tunnel_if})"
        job.done_step("ok", f"via {r.interface}")
        return "ok", summary
