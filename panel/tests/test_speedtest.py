"""Speed test: the networkQuality parser on a real capture, the history file, and the job end to end
(demo source, no network)."""

import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from vpnpanel import audit, speedtest
from vpnpanel.commands import STREAM_LOCAL
from vpnpanel.hub import Hub
from vpnpanel.jobs import KINDS, JobRunner
from vpnpanel.sources import DemoSource
from vpnpanel.speedtest import SpeedHistory, SpeedTestError, parse_networkquality

FIX = Path(__file__).parent / "fixtures"


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.text = (FIX / "networkquality.json").read_text()

    def test_real_capture(self):
        # 2026-12-26, through the tunnel on the reference setup: 29.8 / 33.1 Mbit/s, base RTT 92.5 ms, 111 RPM.
        r = parse_networkquality(self.text, 1000.0)
        self.assertEqual((r.down_mbps, r.up_mbps), (29.78, 33.12))
        self.assertEqual(r.idle_ms, 92.5)
        self.assertEqual(r.rpm, 111.0)
        self.assertEqual(r.loaded_ms, 541)              # 60000 / 111.007
        self.assertEqual(r.bytes_used, 117822248 + 121110528)
        self.assertEqual(r.interface, "utun6")
        self.assertEqual(r.endpoint, "sgsin4-edge-fx-039.aaplimg.com")
        self.assertEqual(r.seconds, 32.5)
        self.assertEqual(r.at, 1000.0)

    def test_breakdown_medians(self):
        # The point of the breakdown: the path barely queued (fresh connection 88 ms vs 87 idle), the
        # low RPM came from inside the loaded connections (766 ms) plus tail spikes (p90 382 ms).
        r = parse_networkquality(self.text, 0)
        self.assertEqual((r.idle_tcp_ms, r.path_ms, r.path_p90_ms, r.self_ms), (87, 88, 382, 766))

    def test_breakdown_optional(self):
        d = json.loads(self.text)
        for k in ("il_tcp_handshake_443", "lud_foreign_tcp_handshake_443", "lud_self_h2_req_resp"):
            d.pop(k)
        r = parse_networkquality(json.dumps({**d, "lud_self_h2_req_resp": ["x", None]}), 0)
        self.assertEqual((r.idle_tcp_ms, r.path_ms, r.self_ms), (None, None, None))
        self.assertEqual(r.down_mbps, 29.78)

    def test_error_fields(self):
        # Field names from `man networkQuality` (error_code / error_domain). Not a real capture: a
        # failed run on this Mac (bad -I interface) printed nothing at all and hung (the timeout case).
        with self.assertRaisesRegex(SpeedTestError, "NSURLErrorDomain -1009"):
            parse_networkquality(json.dumps({"error_code": -1009, "error_domain": "NSURLErrorDomain"}), 0)

    def test_no_output_or_garbage(self):
        for bad in ("", "[speedtest] timeout after 75 s", "[]", json.dumps({"dl_throughput": 1})):
            with self.subTest(bad=bad), self.assertRaises(SpeedTestError):
                parse_networkquality(bad, 0)

    def test_bad_numbers_refused(self):
        d = json.loads(self.text)
        for k, v in (("dl_throughput", "fast"), ("responsiveness", -1), ("base_rtt", True)):
            with self.subTest(k=k), self.assertRaises(SpeedTestError):
                parse_networkquality(json.dumps({**d, k: v}), 0)

    def test_command_is_fixed(self):
        argv, timeout = STREAM_LOCAL["speedtest"]
        self.assertEqual(argv, ("/usr/bin/networkQuality", "-c", "-M", "40"))
        self.assertGreater(timeout, 40)                 # -M alone didn't stop a hung run


class HistoryTests(unittest.TestCase):
    def test_file_roundtrip_mode_and_cap(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "speedtests.jsonl"
            h = SpeedHistory(p)
            base = parse_networkquality((FIX / "networkquality.json").read_text(), 0)
            for i in range(speedtest.KEEP + 5):
                h.add(speedtest.SpeedResult(**{**base.__dict__, "at": float(i)}))
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
            again = SpeedHistory(p).snapshot()
            self.assertEqual(again["last"]["at"], speedtest.KEEP + 4.0)
            self.assertEqual(len(again["runs"]), 20)
            self.assertEqual(len(p.read_text().splitlines()), speedtest.KEEP)

    def test_old_lines_without_breakdown_load(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "speedtests.jsonl"
            old = {k: v for k, v in parse_networkquality((FIX / "networkquality.json").read_text(), 5).__dict__.items()
                   if k not in ("idle_tcp_ms", "path_ms", "path_p90_ms", "self_ms")}
            p.write_text(json.dumps(old) + "\n")
            last = SpeedHistory(p).snapshot()["last"]
            self.assertEqual((last["at"], last["path_ms"]), (5, None))

    def test_bad_lines_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "speedtests.jsonl"
            p.write_text('{"nope": 1}\nnot json\n')
            self.assertIsNone(SpeedHistory(p).snapshot()["last"])

    def test_demo_is_memory_only(self):
        src = DemoSource(seed=1)
        self.assertIsNone(src.speed._path)
        self.assertEqual(len(src.speed.snapshot()["runs"]), 6)      # seeded trend


class JobTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.patch = mock.patch.object(audit, "AUDIT_LOG", Path(self.tmp.name) / "audit.log")
        self.patch.start()
        self.src = DemoSource(seed=2)
        self.src.stream_delay = 0
        self.hub = Hub(self.src)
        self.hub.tick_fast()
        self.jobs = JobRunner(self.src, self.hub)

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def run_job(self):
        job = self.jobs.start(self.jobs.plan("speedtest").id)
        t0 = time.monotonic()
        while job.state == "running" and time.monotonic() - t0 < 5:
            time.sleep(0.01)
        return job

    def test_read_tier_and_plan_says_cost(self):
        self.assertEqual(KINDS["speedtest"].tier, "read")
        self.assertFalse(KINDS["speedtest"].refresh_after)
        p = self.jobs.plan("speedtest")
        self.assertIn("240 MB", " ".join(p.notes))
        self.assertEqual(p.commands, ["/usr/bin/networkQuality -c -M 40"])

    def test_runs_records_and_audits(self):
        before = len(self.src.speed.snapshot()["runs"])
        with mock.patch.object(self.hub, "request_refresh") as refresh:
            job = self.run_job()
        self.assertEqual(job.state, "ok", job.result)
        self.assertRegex(job.result, r"↓ [\d.]+ · ↑ [\d.]+ Mb/s · \d+ ms under load \(\d+ idle\)")
        self.assertEqual([s.state for s in job.steps], ["ok", "ok"])
        self.assertEqual(len(self.src.speed.snapshot()["runs"]), before + 1)
        refresh.assert_not_called()                     # no SSH round after a speed test
        log = (Path(self.tmp.name) / "audit.log").read_text()
        self.assertIn("job speedtest\tstarted", log)
        self.assertIn("job speedtest\tok: ↓", log)
        self.assertIn("speedtest", self.hub.snapshot())

    def test_not_through_tunnel_is_a_warning(self):
        real = self.src._stream_speedtest

        def other_iface():
            rc, lines = real()
            d = json.loads(lines[0]); d["interface_name"] = "en0"
            return rc, [json.dumps(d)]
        with mock.patch.object(self.src, "_stream_speedtest", other_iface):
            job = self.run_job()
        self.assertEqual(job.state, "warn")
        self.assertIn("ran over en0, not the tunnel (utun6)", job.result)

    def test_timeout_fails_and_records_nothing(self):
        before = len(self.src.speed.snapshot()["runs"])
        with mock.patch.object(self.src, "_stream_speedtest", lambda: (-1, ["[speedtest] timeout after 75 s"])):
            job = self.run_job()
        self.assertEqual(job.state, "failed")
        self.assertIn("timeout after 75 s", job.result)
        self.assertEqual(len(self.src.speed.snapshot()["runs"]), before)

    def test_needs_tunnel(self):
        self.src.tunnel_up = False
        self.hub.tick_fast()
        with self.assertRaisesRegex(Exception, "tunnel is down"):
            self.jobs.plan("speedtest")


if __name__ == "__main__":
    unittest.main()
