"""Healthchecks.io: parsers on the captured answers, outage math, the read-write-key refusal, the
latch (no retry storm), the hub loop's backoff, and the retry action behind the CSRF gate."""

import json
import unittest
from pathlib import Path

from vpnpanel import healthchecks as hc
from vpnpanel.hub import Hub
from vpnpanel.sources import DemoSource, FakeHealthchecks

FIX = Path(__file__).parent / "fixtures"
CAP = json.loads((FIX / "hc_capture.json").read_text())


class Stub:
    """Transport stub: answers per path, records calls and the key it was given."""

    def __init__(self, answers):
        self.answers, self.calls, self.keys = answers, [], []

    def __call__(self, path, key):
        self.calls.append(path)
        self.keys.append(key)
        a = self.answers.get(path, (404, b"{}"))
        if isinstance(a, Exception):
            raise a
        return a


def ok(obj):
    return 200, json.dumps(obj).encode()


def answers_from_capture():
    a = {"/checks/": ok(CAP["checks"])}
    for k, v in CAP["flips"].items():
        a[f"/checks/{k}/flips/"] = ok(v)
    return a


class ParserTests(unittest.TestCase):
    def test_checks_from_capture(self):
        checks = hc.parse_checks(CAP["checks"])
        # real capture 2026-12-26: Healthchecks' default check plus the two from the course
        self.assertEqual([c["name"] for c in checks], ["My First Check", "vpn traffic", "vpn up"])
        for c in checks:
            self.assertIn(c["status"], ("new", "up", "grace", "down", "paused"))
            self.assertRegex(c["key"], r"^[0-9a-f]{40}$")       # masked unique_key
            if c["status"] == "new":                            # never pinged
                self.assertIsNone(c["last_ping"])
            else:
                self.assertIsInstance(c["last_ping"], float)
        by = {c["name"]: c for c in checks}
        self.assertEqual((by["vpn up"]["period_s"], by["vpn up"]["grace_s"]), (300, 600))
        self.assertEqual((by["vpn traffic"]["period_s"], by["vpn traffic"]["grace_s"]), (3600, 7200))

    def test_rw_key_answer_refused_and_not_parsed(self):
        c = dict(CAP["checks"]["checks"][0])
        c["ping_url"] = "https://hc-ping.com/SECRET"
        with self.assertRaises(hc.HcError) as e:
            hc.parse_checks({"checks": [c]})
        self.assertEqual(e.exception.kind, "rw-key")
        self.assertNotIn("SECRET", e.exception.detail)

    def test_unsafe_unique_key_refused(self):
        for bad in ("../x", "a/b", "", "k?x=1", "x" * 65):
            c = {**CAP["checks"]["checks"][0], "unique_key": bad}
            with self.subTest(bad=bad), self.assertRaises(hc.HcError):
                hc.parse_checks({"checks": [c]})

    def test_flips_sorted_and_junk_skipped(self):
        f = hc.parse_flips({"flips": [{"timestamp": "2026-12-26T10:00:00+00:00", "up": 1},
                                      {"timestamp": "2026-12-26T09:00:00+00:00", "up": 0},
                                      {"timestamp": "bad", "up": 1}, {"up": 0}, "x"]})
        self.assertEqual([u for _, u in f], [False, True])
        self.assertEqual(hc.parse_flips({"flips": []}), [])
        for bad in ([], {"flips": None}, {}, "x"):
            with self.subTest(bad=bad), self.assertRaises(hc.HcError):
                hc.parse_flips(bad)

    def test_outages(self):
        T = 1_800_000_000
        flips = [(T, True), (T + 100, False), (T + 400, True), (T + 500, True), (T + 900, False)]
        out = hc.outages(flips, T + 1000)
        self.assertEqual(out, [{"start": T + 900, "end": None, "seconds": 100},     # still down, newest first
                               {"start": T + 100, "end": T + 400, "seconds": 300}])
        self.assertEqual(hc.outages([], T), [])

    def test_check_view_counts_last_30_days(self):
        T = 1_800_000_000
        c = hc.parse_checks(CAP["checks"])[0]
        v = hc.check_view(c, [(T - 40 * 86400, False), (T - 40 * 86400 + 60, True), (T - 3600, False), (T - 3300, True)], T)
        self.assertEqual((v["down_30d"], v["down_s_30d"]), (1, 300))
        self.assertEqual(v["history_from"], T - 40 * 86400)
        self.assertEqual(len(v["outages"]), 2)


class ClientTests(unittest.TestCase):
    def test_fetch_ok_uses_key_per_call(self):
        stub = Stub(answers_from_capture())
        c = hc.Healthchecks(stub, lambda: "ro-key")
        views = c.fetch(CAP["captured_at"])
        self.assertEqual(c.state, "ok")
        self.assertEqual(len(views), len(CAP["checks"]["checks"]))
        self.assertEqual(stub.calls[0], "/checks/")
        self.assertEqual(len(stub.calls), 1 + len(views))
        self.assertEqual(set(stub.keys), {"ro-key"})
        self.assertFalse(hasattr(c, "key") or any("ro-key" in repr(v) for v in vars(c).values()))

    def test_no_key_latches_without_a_request(self):
        stub = Stub(answers_from_capture())
        c = hc.Healthchecks(stub, lambda: None)
        for _ in range(3):
            with self.assertRaises(hc.HcError):
                c.fetch(0)
        self.assertEqual((c.state, stub.calls), ("no-key", []))
        self.assertIn(hc.KEYCHAIN_SERVICE, c.detail)

    def test_rejected_key_latches_until_retry(self):
        for status in (401, 403):
            stub = Stub({"/checks/": (status, b"")})
            c = hc.Healthchecks(stub, lambda: "wrong")
            for _ in range(5):
                with self.assertRaises(hc.HcError):
                    c.fetch(0)
            self.assertEqual((c.state, len(stub.calls)), ("auth", 1))     # one request, then silence
            c.retry()
            stub.answers = answers_from_capture()
            c.fetch(CAP["captured_at"])
            self.assertEqual(c.state, "ok")

    def test_rw_key_latches(self):
        checks = {"checks": [{**CAP["checks"]["checks"][0], "uuid": "x", "ping_url": "https://hc-ping.com/x"}]}
        stub = Stub({"/checks/": ok(checks)})
        c = hc.Healthchecks(stub, lambda: "rw")
        with self.assertRaises(hc.HcError):
            c.fetch(0)
        self.assertEqual(c.state, "rw-key")
        self.assertTrue(c.blocked)
        with self.assertRaises(hc.HcError):
            c.fetch(0)
        self.assertEqual(len(stub.calls), 1)

    def test_unreachable_and_http_errors_dont_latch(self):
        for ans in (hc.HcError("unreachable", "healthchecks.io: timed out"), (500, b"oops"), (200, b"not json")):
            stub = Stub({"/checks/": ans})
            c = hc.Healthchecks(stub, lambda: "k")
            with self.assertRaises(hc.HcError):
                c.fetch(0)
            self.assertFalse(c.blocked, c.state)


class HubTests(unittest.TestCase):
    def test_demo_loop_and_view(self):
        src = DemoSource(seed=3)
        hub = Hub(src)
        hub.tick_hc()
        a = hub.snapshot()["alerts"]
        self.assertEqual(a["state"], "ok")
        self.assertEqual(a["setup_cmd"], hc.SETUP_CMD)
        self.assertEqual([c["name"] for c in a["checks"]], ["My First Check", "vpn traffic", "vpn up"])
        # timestamps were moved to "now": the last ping is recent, not days ago
        up = next(c for c in a["checks"] if c["name"] == "vpn up")
        self.assertLess(hub.clock() - up["last_ping"], 3600)
        self.assertEqual(len(up["flips"]), 3)

    def test_backoff_then_latch(self):
        src = DemoSource(seed=3)
        clock = [1_800_000_000.0]
        hub = Hub(src, clock=lambda: clock[0])
        stub = Stub({"/checks/": hc.HcError("unreachable", "down")})
        src.healthchecks = hc.Healthchecks(stub, lambda: "k")
        hub.tick_hc()
        hub.tick_hc()                                   # within backoff: no request
        self.assertEqual(len(stub.calls), 1)
        self.assertEqual(hub.snapshot()["alerts"]["retry_in_s"], 60)
        clock[0] += 61
        hub.tick_hc()
        self.assertEqual(len(stub.calls), 2)
        self.assertEqual(hub.snapshot()["alerts"]["retry_in_s"], 120)
        stub.answers["/checks/"] = (401, b"")
        clock[0] += 121
        hub.tick_hc(); hub.tick_hc(); clock[0] += 9999; hub.tick_hc()
        self.assertEqual(len(stub.calls), 3)            # latched: no more calls, however long we wait
        self.assertEqual(hub.snapshot()["alerts"]["state"], "auth")

    def test_works_with_tunnel_down(self):
        src = DemoSource(seed=3)
        src.tunnel_up = False
        hub = Hub(src)
        hub.tick_fast()
        hub.tick_hc()
        self.assertEqual(hub.snapshot()["alerts"]["state"], "ok")

    def test_fake_unknown_path_404(self):
        self.assertEqual(FakeHealthchecks(lambda: 0)("/checks/zzz/flips/", "k")[0], 404)


if __name__ == "__main__":
    unittest.main()
