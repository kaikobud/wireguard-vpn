"""Job runner: parsers on real captures, plan/confirm rules, one job at a time, prune safety,
journal following (re-attach, failure), the reboot sequence on a fake clock, and audit lines."""

import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from vpnpanel import audit, config, jobs, sources
from vpnpanel.commands import STOPPED, CommandResult
from vpnpanel.hub import Hub
from vpnpanel.jobs import JobError, JobRunner
from vpnpanel.sources import DemoSource, LiveSource

FIX = Path(__file__).parent / "fixtures"


def fixture(name):
    return (FIX / name).read_text()


class Clock:
    def __init__(self, t=1_798_265_600.0):
        self.t = t
        self.lock = threading.Lock()

    def __call__(self):
        with self.lock:
            return self.t

    def sleep(self, s):
        with self.lock:
            self.t += s


def wait_done(job, timeout=10):
    t0 = time.monotonic()
    while job.state == "running":
        if time.monotonic() - t0 > timeout:
            raise AssertionError(f"job {job.kind} still running; log: {[l['text'] for l in job.lines][-5:]}")
        time.sleep(0.01)
    return job


# ---------------------------------------------------------------------------------------------
class ParserTests(unittest.TestCase):
    def test_started_unit(self):
        s = jobs.parse_started_unit("Running as unit: vpnpanel-probe-ok.service; invocation ID: ea30b82f4cc94442b41be1930bf77bdc\n")
        self.assertEqual(s, jobs.StartedUnit("vpnpanel-probe-ok.service", "ea30b82f4cc94442b41be1930bf77bdc"))
        self.assertIsNone(jobs.parse_started_unit("Failed to start transient service unit: Unit apt-monthly.service was already loaded"))

    def entries(self, name):
        lines = fixture(name).splitlines()
        inv = json.loads(lines[0])["INVOCATION_ID"]
        return [e for e in (jobs.parse_journal_line(l, inv) for l in lines) if e]

    def test_journal_success(self):
        es = self.entries("journal_vpnpanel-probe-ok.jsonl")
        self.assertEqual([e.text for e in es if e.own], ["hello from ok"])
        self.assertEqual(es[-1].end, "ok")
        self.assertEqual([e.end for e in es[:-1]], [None, None])

    def test_journal_failure_carries_result_and_exit_status(self):
        es = self.entries("journal_vpnpanel-probe-bad.jsonl")
        self.assertEqual(es[-1].end, "failed")
        self.assertEqual(es[-1].result, "exit-code")
        self.assertEqual([e.exit_status for e in es if e.exit_status], ["3"])

    def test_journal_ignores_other_invocations_and_junk(self):
        line = fixture("journal_vpnpanel-probe-ok.jsonl").splitlines()[1]
        self.assertIsNone(jobs.parse_journal_line(line, "0" * 32))
        self.assertIsNone(jobs.parse_journal_line("-- No entries --", "0" * 32))
        self.assertIsNone(jobs.parse_journal_line("[1,2]", "0" * 32))

    def test_real_upgrade_journal(self):
        es = self.entries("journal_apt-monthly.jsonl")
        texts = [e.text for e in es]
        self.assertIn("0 upgraded, 0 newly installed, 2 to remove and 0 not upgraded.", texts)
        # dpkg's \r progress line arrives as a byte array: shown as its final state, like a terminal
        self.assertIn("(Reading database ... 107323 files and directories currently installed.)", texts)
        ends = [e.end for e in es if e.end]
        self.assertEqual(ends, ["ok"])

    def test_journal_message_shapes(self):
        self.assertEqual(jobs.journal_message("plain"), "plain")
        self.assertEqual(jobs.journal_message(list(b"a\r50%\rdone\r")), "done")
        self.assertEqual(jobs.journal_message(None), "")
        self.assertEqual(jobs.journal_message(["x"]), "")

    def test_mask(self):
        self.assertEqual(jobs.mask("PrivateKey = abcDEF123+/="), "PrivateKey = (hidden)")
        self.assertEqual(jobs.mask("PresharedKey=xyz"), "PresharedKey = (hidden)")
        self.assertEqual(jobs.mask("curl https://hc-ping.com/1b2c-33ff/fail"), "curl https://hc-ping.com/(hidden)")
        self.assertEqual(jobs.mask("nothing secret"), "nothing secret")

    def test_monthly_summary(self):
        self.assertEqual(jobs.parse_monthly_summary(fixture("job_monthly_check.txt").splitlines()), 0)
        self.assertEqual(jobs.parse_monthly_summary(["WARN  x", "== 2 warning(s)"]), 2)
        self.assertIsNone(jobs.parse_monthly_summary(["ssh: connect to host 10.8.0.1 port 22: timed out"]))

    def test_backup_output(self):
        out = jobs.parse_backup_output(fixture("job_backup.txt").splitlines())
        self.assertEqual(out.name, "wg-backup-20261226-142526.tar.gz.age")
        self.assertIn("etc/wireguard/wg0.conf", out.entries)
        self.assertEqual(jobs.missing_entries(out.entries), [])
        self.assertEqual(jobs.missing_entries([e for e in out.entries if "AdGuardHome.yaml" not in e]),
                         ["opt/AdGuardHome/AdGuardHome.yaml"])
        self.assertIsNone(jobs.parse_backup_output(["age: error: no identity matched"]).name)

    def test_boot_id_and_is_active(self):
        self.assertEqual(jobs.parse_boot_id("94220a0f-bcfd-4534-816a-51aed5ef696f\n2026-12-25 20:15:00\n"),
                         ("94220a0f-bcfd-4534-816a-51aed5ef696f", "2026-12-25 20:15:00"))
        self.assertIsNone(jobs.parse_boot_id("ssh: connect to host 10.8.0.1: timed out"))
        self.assertEqual(jobs.parse_is_active("active\ninactive\n", ("a", "b", "c")),
                         {"a": "active", "b": "inactive", "c": "unknown"})


# ---------------------------------------------------------------------------------------------
class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit_file = Path(self.tmp.name) / "audit.log"
        p = mock.patch.object(audit, "AUDIT_LOG", self.audit_file)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)
        self.clock = Clock()
        self.src = DemoSource(seed=3, clock=self.clock)
        self.src.stream_delay = 0
        self.hub = Hub(self.src, clock=self.clock)
        self.hub.tick_fast()
        self.hub.tick_slow()
        self.run_ = JobRunner(self.src, self.hub, clock=self.clock, sleep=self.clock.sleep)

    def go(self, kind):
        return wait_done(self.run_.start(self.run_.plan(kind).id))

    def test_monthly_check(self):
        j = self.go("monthly-check")
        self.assertEqual((j.state, j.result), ("ok", "monthly check: 0 warning(s)"))
        self.assertTrue(any("same as the script" in l["text"] for l in j.lines))
        self.assertEqual([s.state for s in j.steps], ["ok", "ok"])

    def test_plan_is_single_use_and_expires(self):
        p = self.run_.plan("monthly-check")
        wait_done(self.run_.start(p.id))
        with self.assertRaisesRegex(JobError, "expired or was already used"):
            self.run_.start(p.id)
        p2 = self.run_.plan("monthly-check")
        self.clock.sleep(jobs.PLAN_TTL_S)
        with self.assertRaisesRegex(JobError, "expired"):
            self.run_.start(p2.id)
        with self.assertRaisesRegex(JobError, "expired"):
            self.run_.start("made-up-id")
        with self.assertRaises(ValueError):
            self.run_.plan("rm-rf")

    def test_one_job_at_a_time(self):
        gate = threading.Event()
        orig = self.run_._job_monthly_check
        self.run_._job_monthly_check = lambda job: (gate.wait(5), orig(job))[1]
        p1, p2 = self.run_.plan("monthly-check"), self.run_.plan("backup")
        j1 = self.run_.start(p1.id)
        with self.assertRaisesRegex(JobError, "one job at a time"):
            self.run_.start(p2.id)
        with self.assertRaisesRegex(JobError, "one job at a time"):
            self.run_.plan("reboot")
        self.assertEqual(self.run_.snapshot()["running"]["kind"], "monthly-check")
        gate.set()
        wait_done(j1)
        self.assertIsNone(self.run_.snapshot()["running"])

    def test_needs_tunnel(self):
        self.src.tunnel_up = False
        self.hub.tick_fast()
        with self.assertRaisesRegex(JobError, "tunnel is down"):
            self.run_.plan("upgrade")

    def test_backup_deletes_exactly_the_planned_files(self):
        self.src._backups.append(("wg-backup-20261201-000000.tar.gz.age", 1.0))
        p = self.run_.plan("backup")
        self.assertEqual(p.data["delete"], ["wg-backup-20261201-000000.tar.gz.age", "wg-backup-20261226-022350.tar.gz.age"])
        self.assertIn("rm ~/vpn-backups/wg-backup-20261201-000000.tar.gz.age", p.commands)
        self.src._backups.append(("wg-backup-20261227-000000.tar.gz.age", 2.0))       # appeared after confirming
        j = wait_done(self.run_.start(p.id))
        self.assertEqual(j.state, "ok", j.result)
        names = [n for n, _ in self.src.backups()]
        self.assertIn("wg-backup-20261227-000000.tar.gz.age", names)                     # not in the plan: kept
        self.assertEqual(len(names), 2)                                                  # new one + the unplanned one
        self.assertIn("2 older deleted", j.result)

    def test_incomplete_backup_deletes_nothing(self):
        p = self.run_.plan("backup")
        self.src._backups.append(("wg-backup-20261226-142526.tar.gz.age", 2.0))   # the file the fixture names
        bad = [l for l in fixture("job_backup.txt").splitlines() if "AdGuardHome.yaml" not in l]
        with mock.patch.object(self.src, "_stream_backup", lambda: (0, bad)):
            j = wait_done(self.run_.start(p.id))
        self.assertEqual(j.state, "failed")
        self.assertIn("lacks opt/AdGuardHome/AdGuardHome.yaml; nothing was deleted", j.result)
        self.assertIn("wg-backup-20261226-022350.tar.gz.age", [n for n, _ in self.src.backups()])
        self.assertEqual([s.state for s in j.steps], ["ok", "fail", "skip"])

    def test_failed_backup_script_deletes_nothing(self):
        p = self.run_.plan("backup")
        with mock.patch.object(self.src, "_stream_backup", lambda: (255, ["ssh: connect to host 10.8.0.1 port 22: timed out"])):
            j = wait_done(self.run_.start(p.id))
        self.assertEqual(j.state, "failed")
        self.assertEqual(len(self.src.backups()), 1)

    def test_upgrade_then_reboot_story(self):
        self.src.toggle_warnings()
        j = self.go("upgrade")
        self.assertEqual(j.state, "warn", j.result)
        self.assertIn("reboot required (linux-image-6.8.0-170-generic", j.result)
        self.assertTrue(any(l["text"] == "apt-monthly.service: Deactivated successfully." for l in j.lines))
        r = self.go("reboot")
        self.assertEqual(r.state, "ok", [l["text"] for l in r.lines])
        self.assertRegex(r.result, r"rebooted: back in \d+ s, new boot ID, 4/4 services active")
        self.assertEqual(r.progress["phase"], "done")
        self.assertEqual([s.state for s in r.steps], ["ok"] * 6)
        st = jobs.serverfacts.status_view(self.run_._agent("status"), self.clock())
        self.assertFalse(st["reboot"]["required"])

    def test_reboot_that_never_happens_fails(self):
        self.src.reboot_down_s = 0                           # server never goes away
        j = self.go("reboot")
        self.assertEqual(j.state, "failed")
        self.assertIn("still answering: gave up after 90 s", j.result)

    def test_reboot_with_unchanged_boot_id_fails(self):
        with mock.patch.object(self.src, "_cmd_boot_id", lambda: (0, "94220a0f-bcfd-4534-816a-51aed5ef696f\n2026-12-25 20:15:00\n")):
            j = self.go("reboot")
        self.assertEqual(j.state, "failed")
        self.assertIn("boot ID unchanged", j.result)

    def test_follow_reattaches_and_dedupes(self):
        lines = fixture("journal_apt-monthly.jsonl").splitlines()
        calls = []

        def follow():
            calls.append(1)
            if len(calls) == 1:
                return 255, lines[:10]                       # SSH dropped mid-run
            return 0, lines                                  # re-attach: -n 500 replays the start again
        with mock.patch.object(self.src, "_stream_upgrade_follow", follow):
            j = self.go("upgrade")
        self.assertEqual(j.state, "ok", j.result)
        self.assertEqual(len(calls), 2)
        texts = [l["text"] for l in j.lines]
        self.assertEqual(texts.count("Hit:1 http://security.ubuntu.com/ubuntu noble-security InRelease"), 1)
        self.assertTrue(any("keeps running on the server. Re-attaching" in t for t in texts))

    def test_failed_unit_fails_the_job(self):
        bad = fixture("journal_vpnpanel-probe-bad.jsonl").splitlines()
        inv = json.loads(bad[0])["INVOCATION_ID"]
        with mock.patch.object(self.src, "_stream_upgrade_start", lambda: (0, [f"Running as unit: apt-monthly.service; invocation ID: {inv}"])), \
             mock.patch.object(self.src, "_stream_upgrade_follow", lambda: (0, bad)):
            j = self.go("upgrade")
        self.assertEqual(j.state, "failed")
        self.assertEqual(j.result, "apt-monthly failed: result 'exit-code', exit status 3")

    def test_unit_already_running(self):
        msg = ["Failed to start transient service unit: Unit apt-monthly.service was already loaded or has a fragment file."]
        with mock.patch.object(self.src, "_stream_upgrade_start", lambda: (1, msg)):
            j = self.go("upgrade")
        self.assertEqual(j.state, "failed")
        self.assertIn("is one already running? journalctl -u apt-monthly", j.result)

    def test_agh_update_real_capture_no_update(self):
        j = self.go("agh-update")
        self.assertEqual(j.state, "ok", j.result)
        self.assertRegex(j.result, r"AdGuard Home v1\.0\.3: already the newest, nothing changed \(backup wg-backup-")
        texts = [l["text"] for l in j.lines]
        self.assertTrue(any(t.endswith("[info] no updates available") for t in texts))
        self.assertIn("agh-update.service: Deactivated successfully.", texts)
        self.assertEqual(len(self.src.backups()), 2)            # pre-update backup added, nothing deleted

    def test_agh_plan_falls_back_to_agent_facts(self):
        # No AdGuard API data (never polled here): versions come from the agent's status + slow tiers.
        p = self.run_.plan("agh-update")
        self.assertIn("v1.0.3 → v1.0.3 (no newer version known", p.what[1])
        self.assertEqual(p.button, "Back up and check")
        self.src.toggle_warnings()
        self.hub.request_refresh()
        self.hub.tick_slow()
        p = self.run_.plan("agh-update")
        self.assertIn("v1.0.3 → v1.0.4.", p.what[1])
        self.assertEqual(p.button, "Back up and update")

    def test_audit_lines(self):
        self.go("monthly-check")
        log = self.audit_file.read_text().splitlines()
        self.assertEqual([l.split("\t")[1:] for l in log],
                         [["demo", "job monthly-check", "started"], ["demo", "job monthly-check", "ok: monthly check: 0 warning(s)"]])
        self.assertEqual(os.stat(self.audit_file).st_mode & 0o777, 0o600)

    def test_internal_error_still_ends_the_job(self):
        self.run_._job_monthly_check = lambda job: 1 / 0
        j = self.go("monthly-check")
        self.assertEqual(j.state, "failed")
        self.assertIn("internal error: ZeroDivisionError", j.result)
        self.assertIsNone(self.run_.snapshot()["running"])

    def test_log_is_masked_and_capped(self):
        j = jobs.Job(jobs.Plan("p", "monthly-check", "t", "read", "b", [], [], [], 0), ["s"], self.clock)
        j.log("PrivateKey = SECRET")
        self.assertEqual(j.lines[0]["text"], "PrivateKey = (hidden)")
        for i in range(jobs.MAX_LINES + 5):
            j.log(str(i))
        self.assertEqual(len(j.lines), jobs.MAX_LINES)
        self.assertEqual(j.lines[-1]["seq"], jobs.MAX_LINES + 6)
        lines, _, _ = j.wait(j.lines[-1]["seq"] - 2, j.version, 0)
        self.assertEqual(len(lines), 2)


# ---------------------------------------------------------------------------------------------
class BackupFileSafetyTests(unittest.TestCase):
    """LiveSource's file operations, on a temporary ~/vpn-backups."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / "vpn-backups"
        self.dir.mkdir()
        p = mock.patch.object(config, "BACKUP_DIR", self.dir)
        p.start()
        self.addCleanup(p.stop)
        self.src = LiveSource.__new__(LiveSource)          # no SSH runner needed for file ops

    def test_deletes_a_real_backup(self):
        f = self.dir / "wg-backup-20261226-022350.tar.gz.age"
        f.write_bytes(b"x" * 10)
        self.assertEqual(self.src.backup_size(f.name), 10)
        self.src.delete_backup(f.name)
        self.assertFalse(f.exists())
        self.assertIsNone(self.src.backup_size(f.name))
        with self.assertRaises(FileNotFoundError):
            self.src.delete_backup(f.name)

    def test_refuses_names_that_are_not_backups(self):
        outside = Path(self.tmp.name) / "important.txt"
        outside.write_text("keep me")
        for bad in ("../important.txt", "wg-backup-20261226-022350.tar.gz.age/../../important.txt",
                    "wg-backup-x.tar.gz.age", "/etc/passwd", "", "wg-backup-20261226-022350.tar.gz.age\n"):
            with self.assertRaises(ValueError, msg=bad):
                self.src.delete_backup(bad)
        self.assertTrue(outside.exists())

    def test_refuses_a_symlink(self):
        target = Path(self.tmp.name) / "important.txt"
        target.write_text("keep me")
        link = self.dir / "wg-backup-20261226-022350.tar.gz.age"
        os.symlink(target, link)
        self.assertIsNone(self.src.backup_size(link.name))
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            self.src.delete_backup(link.name)
        self.assertTrue(target.exists())


if __name__ == "__main__":
    unittest.main()
