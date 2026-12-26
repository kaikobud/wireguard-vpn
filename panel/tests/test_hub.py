"""Collector logic with the demo source and a fake clock: rates, health, backoff, subscribers."""

import unittest

from vpnpanel import config
from vpnpanel.commands import CommandResult
from vpnpanel.hub import Hub
from vpnpanel.sources import DEMO_EXIT_IP, DemoSource


class Clock:
    def __init__(self, t=1_798_265_600.0):
        self.t = t

    def __call__(self):
        return self.t


class HubTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.src = DemoSource(seed=7, clock=self.clock)
        self.hub = Hub(self.src, clock=self.clock)

    def test_rates_need_two_samples(self):
        self.hub.tick_fast()
        self.assertIsNone(self.hub.snapshot()["rate_mbps"]["down"])      # unknown, not zero
        self.clock.t += config.FAST_INTERVAL_S
        self.hub.tick_fast()
        s = self.hub.snapshot()
        self.assertGreater(s["rate_mbps"]["down"], 0)
        self.assertEqual(s["tunnel"]["interface"], "utun6")
        self.assertIsNotNone(s["rtt_ms"])

    def test_rate_reset_after_pause(self):
        self.hub.tick_fast()
        self.clock.t += 60                      # tab was hidden for a minute: no polling
        self.hub.tick_fast()
        self.assertIsNone(self.hub.snapshot()["rate_mbps"]["down"])
        self.clock.t += config.FAST_INTERVAL_S
        self.hub.tick_fast()
        self.assertGreater(self.hub.snapshot()["rate_mbps"]["down"], 0)

    def _record(self):
        calls = []
        orig = self.src.run
        self.src.run = lambda n: (calls.append(n), orig(n))[1]
        return calls

    def test_all_ok_when_healthy(self):
        self.hub.tick_fast()
        self.hub.tick_slow()
        s = self.hub.snapshot()
        self.assertEqual(s["summary"]["warn"], 0, [c for c in s["checks"] if c["level"] == "warn"])
        self.assertEqual(s["summary"]["pending"], 0)
        ids = [c["id"] for c in s["checks"]]
        self.assertEqual(ids[:2], ["wg_active", "peers"])                    # script order
        self.assertEqual(ids[-3:], ["exit_ip", "backup", "age_key"])
        self.assertEqual(s["exit_ip"]["ip"], DEMO_EXIT_IP)
        self.assertEqual(s["server"]["live"]["peers"][0]["name"], "mac")
        self.assertTrue(s["header"].startswith("== Server: vpn-server, Ubuntu 24.04"))

    def test_tiers_follow_their_intervals(self):
        calls = self._record()
        self.hub.tick_fast()
        self.hub.tick_slow()                                   # first tick: everything
        self.assertEqual([c for c in calls if c.startswith("agent_")], ["agent_live", "agent_status", "agent_slow"])
        for dt, expect in ((10, ["agent_live"]), (60, ["agent_live", "agent_status"]),
                           (config.SLOW_TIER_INTERVAL_S, ["agent_live", "agent_status", "agent_slow"])):
            calls.clear()
            self.clock.t += dt
            self.hub.tick_fast()
            self.hub.tick_slow()
            self.assertEqual([c for c in calls if c.startswith("agent_")], expect, f"after +{dt}s")

    def test_refresh_runs_status_and_slow_now(self):
        self.hub.tick_fast()
        self.hub.tick_slow()
        calls = self._record()
        self.clock.t += 10
        self.hub.request_refresh()
        self.hub.tick_slow()
        self.assertEqual([c for c in calls if c.startswith("agent_")], ["agent_live", "agent_status", "agent_slow"])

    def test_tunnel_down_skips_ssh_and_warns_like_the_script(self):
        self.src.tunnel_up = False
        calls = self._record()
        self.hub.tick_fast()
        self.hub.tick_slow()
        s = self.hub.snapshot()
        self.assertFalse([c for c in calls if c.startswith("agent_")])
        self.assertNotIn("ping_server", calls)
        self.assertNotIn("exit_ip", calls)
        self.assertFalse(s["tunnel"]["connected"])
        self.assertIsNone(s["ssh"]["ok"])            # unknown, not failed: we didn't try
        first = s["checks"][0]
        self.assertEqual((first["id"], first["level"]), ("ssh", "warn"))
        self.assertEqual(first["text"], "could not run the server checks over 'ssh vpn' (tunnel down?)")
        self.assertEqual(next(c for c in s["checks"] if c["id"] == "exit_ip")["level"], "warn")

    def _failing(self, names=("agent_live", "agent_status", "agent_slow"), out="", rc=255):
        orig = self.src.run
        counted = []
        def run(n):
            if n in names:
                counted.append(n)
                return CommandResult(n, rc, out, "ssh: connect to host 10.8.0.1 port 22: Operation timed out" if rc else "", 5)
            return orig(n)
        self.src.run = run
        return counted

    def test_ssh_backoff_doubles_and_caps(self):
        self._failing()
        self.hub.tick_fast()
        waits = []
        for _ in range(6):
            self.hub.tick_slow()
            s = self.hub.snapshot()
            waits.append(s["ssh"]["retry_in_s"])
            self.clock.t += s["ssh"]["retry_in_s"]   # jump to the next allowed attempt
        self.assertEqual(waits, [10, 20, 40, 80, 120, 120])
        self.assertIn("timed out", s["ssh"]["error"])
        self.assertEqual(s["checks"][0]["id"], "ssh")

    def test_backoff_skips_attempts_before_retry_time(self):
        n_calls = self._failing()
        self.hub.tick_fast()
        self.hub.tick_slow()
        self.clock.t += 5            # before the 10 s backoff expires
        self.hub.tick_slow()
        self.assertEqual(n_calls, ["agent_live"])     # one try; the failure also stops the other tiers

    def test_garbage_from_agent_is_a_failure(self):
        self._failing(out="<html>not json</html>", rc=0)
        self.hub.tick_fast()
        self.hub.tick_slow()
        s = self.hub.snapshot()
        self.assertFalse(s["ssh"]["ok"])
        self.assertIn("not JSON", s["ssh"]["error"])

    def test_failure_after_success_reports_could_not_run(self):
        self.hub.tick_fast()
        self.hub.tick_slow()
        self._failing()
        self.clock.t += 10
        self.hub.tick_slow()
        s = self.hub.snapshot()
        self.assertEqual([c["id"] for c in s["checks"] if c["section"] == "server"], ["ssh"])
        self.assertIsNotNone(s["server"]["status"])    # last known data stays for the cards (shown as stale)

    def test_stale_handshake_age_keeps_growing(self):
        self.src._hs_epoch = int(self.clock.t) - 100
        self.hub.tick_fast()
        self.hub.tick_slow()
        self.clock.t += 400         # no new handshake data, age keeps growing between SSH polls
        s = self.hub.snapshot()
        self.assertGreater(s["handshake"]["age_s"], config.HANDSHAKE_OK_S)

    def test_demo_warnings(self):
        self.src.warnings = True
        self.hub.tick_fast()
        self.hub.tick_slow()
        s = self.hub.snapshot()
        warns = {c["id"] for c in s["checks"] if c["level"] == "warn"}
        self.assertEqual(warns, {"reboot", "kernel", "failed_units", "security_updates", "agh_version"})
        self.assertIn("3 update(s) waiting in total", next(c["text"] for c in s["checks"] if c["id"] == "updates_total"))

    def test_connecting_wakes_the_slow_loop(self):
        self.assertFalse(self.hub._wake.is_set())
        self.hub.tick_fast()                     # first sight of a connected tunnel
        self.assertTrue(self.hub._wake.is_set())

    def test_no_warning_before_first_checks(self):
        self.hub.tick_fast()                     # tunnel up, nothing fetched yet
        s = self.hub.snapshot()
        self.assertEqual(s["summary"]["warn"], 0, [c["text"] for c in s["checks"] if c["level"] == "warn"])

    def test_not_ready_until_first_tick(self):
        self.assertFalse(self.hub.snapshot()["ready"])
        self.hub.tick_fast()
        self.assertTrue(self.hub.snapshot()["ready"])

    def test_subscribe_gets_immediate_snapshot(self):
        q = self.hub.subscribe()
        self.assertIn('"mode":"demo"', q.get_nowait())
        self.hub.unsubscribe(q)
        self.assertEqual(len(self.hub._subs), 0)


if __name__ == "__main__":
    unittest.main()


class AdGuardHubTests(unittest.TestCase):
    """The AdGuard loop: cadence, tunnel-down, backoff, and the auth latch."""

    def setUp(self):
        self.clock = Clock()
        self.src = DemoSource(seed=7, clock=self.clock)
        self.hub = Hub(self.src, clock=self.clock)
        self.fake = self.src.adguard._transport               # demo's FakeAdGuard (records calls)
        self.hub.tick_fast()

    def test_first_tick_fetches_everything_then_only_status_and_stats(self):
        self.hub.tick_agh()
        self.assertEqual(self.fake.calls, ["status", "stats", "filtering", "version"])
        a = self.hub.snapshot()["adguard"]
        self.assertEqual(a["state"], "ok")
        self.assertTrue(a["status"]["protection"] and a["stats"]["queries"] and a["filtering"]["lists"])
        self.fake.calls.clear()
        self.clock.t += config.AGH_INTERVAL_S
        self.hub.tick_agh()
        self.assertEqual(self.fake.calls, ["status", "stats"])
        self.clock.t += config.AGH_FILTERING_S
        self.fake.calls.clear()
        self.hub.tick_agh()
        self.assertEqual(self.fake.calls, ["status", "stats", "filtering"])

    def test_tunnel_down_no_calls(self):
        self.src.tunnel_up = False
        self.hub.tick_fast()
        self.hub.tick_agh()
        self.assertEqual(self.fake.calls, [])
        self.assertEqual(self.hub.snapshot()["adguard"]["state"], "tunnel-down")

    def test_auth_failure_stops_polling_until_retry(self):
        calls = []

        def bad(name, method, path, query, body):
            calls.append(name)
            return 401, b""
        self.src.adguard._transport = bad
        for _ in range(6):
            self.hub.tick_agh()
            self.clock.t += config.AGH_INTERVAL_S
        self.assertEqual(calls, ["status"])                    # exactly one failed login, ever
        a = self.hub.snapshot()["adguard"]
        self.assertEqual(a["state"], "auth")
        self.assertIn("security add-generic-password", a["setup_cmd"])
        self.src.adguard.retry()
        self.hub.tick_agh()
        self.assertEqual(calls, ["status", "status"])          # one more try per Retry click

    def test_unreachable_backs_off(self):
        from vpnpanel.adguard import AghError
        calls = []

        def down(*a):
            calls.append(1)
            raise AghError("unreachable", "timed out")
        self.src.adguard._transport = down
        self.hub.tick_agh()                                     # fail 1 -> wait 10 s
        self.clock.t += 5
        self.hub.tick_agh()                                     # too early: skipped
        self.assertEqual(len(calls), 1)
        self.clock.t += 6
        self.hub.tick_agh()                                     # fail 2 -> wait 20 s
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.hub.snapshot()["adguard"]["retry_in_s"], 20)

    def test_update_available_from_adguards_own_check(self):
        self.hub.tick_agh()
        self.assertIsNone(self.hub.snapshot()["adguard"]["update"])
        self.src.warnings = True
        self.hub.request_agh_refresh({"version"})
        self.hub.tick_agh()
        self.assertEqual(self.hub.snapshot()["adguard"]["update"], "v1.0.4")

    def test_pause_shows_absolute_end(self):
        self.hub.tick_agh()
        self.src.adguard.pause(10)
        self.hub.tick_agh()
        st = self.hub.snapshot()["adguard"]["status"]
        self.assertFalse(st["protection"])
        self.assertAlmostEqual(st["paused_until"], self.clock.t + 600, delta=1)

    def test_snapshot_never_contains_the_password(self):
        import json
        self.hub.tick_agh()
        self.assertNotIn("Authorization", json.dumps(self.hub.snapshot()))

