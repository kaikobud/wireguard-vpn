"""Menu-bar view: the verdict, the lease that keeps the background pace alive, the /api/glance
gate, and the --managed launch (token over stdin, exit when the app's pipe closes)."""

import http.client
import json
import os
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

from vpnpanel import config, security
from vpnpanel.glance import glance
from vpnpanel.hub import BACKGROUND, FULL, Hub
from vpnpanel.sources import DemoSource

from .test_hub import Clock

PANEL = Path(__file__).resolve().parent.parent


def healthy_hub(clock=None):
    clock = clock or Clock()
    hub = Hub(DemoSource(seed=7, clock=clock), clock=clock)
    hub.tick_fast()
    hub.tick_slow()
    hub.tick_agh()
    return hub, clock


class VerdictTests(unittest.TestCase):
    def test_starting_before_first_tick(self):
        hub = Hub(DemoSource(seed=7))
        g = glance(hub.snapshot())
        self.assertEqual((g["level"], g["title"]), ("starting", "Starting…"))

    def test_all_ok_when_healthy(self):
        hub, _ = healthy_hub()
        g = glance(hub.snapshot())
        self.assertEqual((g["level"], g["title"]), ("ok", "All OK"))
        self.assertEqual(g["warnings"], [])
        self.assertTrue(g["tunnel"]["connected"])
        self.assertGreater(g["traffic"]["cap_gb"], 0)
        self.assertIsNotNone(g["adguard"]["blocked_pct"])
        self.assertEqual(g["labels"]["tunnel"], config.TUNNEL)            # the app shows the panel's names
        self.assertEqual((g["labels"]["here"], g["labels"]["server"]), (config.HERE_LABEL, config.SERVER_LABEL))

    def test_labels_fall_back_when_config_is_missing(self):
        g = glance({"ready": False})
        self.assertEqual((g["labels"]["here"], g["labels"]["server"]), ("Mac", "VPN server"))

    def test_warnings_keep_the_script_wording(self):
        hub, _ = healthy_hub()
        hub.source.toggle_warnings()
        hub.request_refresh()
        hub.tick_slow()
        s = hub.snapshot()
        g = glance(s)
        texts = [c["text"] for c in s["checks"] if c["level"] == "warn"]
        self.assertGreater(len(texts), 0)
        self.assertEqual(g["level"], "warn")
        self.assertEqual(g["title"], f"{len(texts)} warning{'s' if len(texts) != 1 else ''}")
        self.assertEqual([w["text"] for w in g["warnings"]], texts)

    def test_tunnel_down_beats_warnings(self):
        hub, _ = healthy_hub()
        hub.source.tunnel_up = False
        hub.tick_fast()
        g = glance(hub.snapshot())
        self.assertEqual((g["level"], g["title"]), ("down", "Tunnel off"))
        self.assertFalse(g["tunnel"]["connected"])
        self.assertIsNone(g["handshake_age_s"])                # the old age would look like live health

    def test_pending_is_not_all_ok(self):
        snap = {"ready": True, "tunnel": {"connected": True}, "summary": {"ok": 3, "warn": 0, "pending": 2}, "checks": []}
        self.assertEqual(glance(snap)["level"], "pending")

    def test_one_warning_singular(self):
        snap = {"ready": True, "tunnel": {"connected": True}, "summary": {"warn": 1},
                "checks": [{"level": "warn", "text": "x", "card": "server"}]}
        self.assertEqual(glance(snap)["title"], "1 warning")

    def test_no_secrets_and_small(self):
        hub, _ = healthy_hub()
        raw = json.dumps(glance(hub.snapshot()))
        self.assertLess(len(raw), 2000)
        for word in ("PrivateKey", "PresharedKey", "password", "hc-ping"):
            self.assertNotIn(word, raw)


class LeaseTests(unittest.TestCase):
    def test_nobody_watching_means_no_pace(self):
        hub = Hub(DemoSource(seed=7), clock=Clock())
        self.assertIsNone(hub.watch_mode())

    def test_lease_gives_background_then_expires(self):
        clock = Clock()
        hub = Hub(DemoSource(seed=7, clock=clock), clock=clock)
        hub.touch_background()
        self.assertEqual(hub.watch_mode(), BACKGROUND)
        clock.t += config.BG_LEASE_S - 1
        self.assertEqual(hub.watch_mode(), BACKGROUND)
        clock.t += 2
        self.assertIsNone(hub.watch_mode())                    # app stopped asking: polling stops

    def test_touch_reports_a_resume_once(self):
        clock = Clock()
        hub = Hub(DemoSource(seed=7, clock=clock), clock=clock)
        self.assertTrue(hub.touch_background())               # first ask: data is from before
        self.assertFalse(hub.touch_background())
        clock.t += config.BG_LEASE_S + 1                       # Mac slept
        self.assertTrue(hub.touch_background())

    def test_background_exit_ip_and_slow_tier_are_rare(self):
        hub, clock = healthy_hub()
        calls = []
        orig = hub.source.run
        hub.source.run = lambda n: (calls.append(n), orig(n))[1]
        for _ in range(int(config.BG_EXIT_IP_S // config.BG_SLOW_LOOP_S) - 1):
            clock.t += config.BG_SLOW_LOOP_S
            hub.touch_background()
            hub.tick_fast()
            hub.tick_slow()
        self.assertNotIn("exit_ip", calls)                     # full pace would have asked 5 times
        self.assertNotIn("agent_slow", calls)

    def test_a_tab_wins_over_the_lease(self):
        hub = Hub(DemoSource(seed=7), clock=Clock())
        hub.touch_background()
        q = hub.subscribe()
        self.assertEqual(hub.watch_mode(), FULL)
        hub.unsubscribe(q)
        self.assertEqual(hub.watch_mode(), BACKGROUND)

    def test_first_tab_wakes_sleeping_loops(self):
        hub = Hub(DemoSource(seed=7), clock=Clock())
        q = hub.subscribe()
        self.assertTrue(hub._fast_wake.is_set() and hub._wake.is_set() and hub._agh_wake.is_set())
        hub._fast_wake.clear()
        q2 = hub.subscribe()                                   # a second tab changes nothing
        self.assertFalse(hub._fast_wake.is_set())
        hub.unsubscribe(q)
        hub.unsubscribe(q2)

    def test_background_pace_for_server_tiers(self):
        hub, clock = healthy_hub()
        calls = []
        orig = hub.source.run
        hub.source.run = lambda n: (calls.append(n), orig(n))[1]
        hub.touch_background()
        for dt, expect in ((config.SLOW_INTERVAL_S, []),                     # full pace would run live here
                           (config.BG_LIVE_S - config.SLOW_INTERVAL_S, ["agent_live"]),
                           (config.BG_STATUS_S - config.BG_LIVE_S, ["agent_live", "agent_status"])):
            calls.clear()
            clock.t += dt
            hub.touch_background()
            hub.tick_fast()
            hub.tick_slow()
            self.assertEqual([c for c in calls if c.startswith("agent_")], expect, f"after +{dt}s")

    def test_rate_survives_the_background_fast_interval(self):
        hub, clock = healthy_hub()
        hub.touch_background()
        clock.t += config.BG_FAST_S
        hub.tick_fast()
        self.assertGreater(hub.snapshot()["rate_mbps"]["down"], 0)       # 10 s apart is a sample, not a gap

    def test_two_ticks_at_once_make_no_absurd_rate(self):
        hub, clock = healthy_hub()
        clock.t += config.FAST_INTERVAL_S                      # second sample, 2 s later: a real rate
        hub.tick_fast()
        before = hub.snapshot()["rate_mbps"]["down"]
        self.assertIsNotNone(before)
        clock.t += 0.01                                        # a tab appears and wakes the loop
        hub.tick_fast()
        self.assertEqual(hub.snapshot()["rate_mbps"]["down"], before)
        clock.t += config.FAST_INTERVAL_S
        hub.tick_fast()
        self.assertLess(hub.snapshot()["rate_mbps"]["down"], 100)        # demo link is ~tens of Mb/s

    def test_snapshot_says_which_pace(self):
        hub, _ = healthy_hub()
        self.assertIsNone(hub.snapshot()["watch"])
        hub.touch_background()
        self.assertEqual(hub.snapshot()["watch"], BACKGROUND)


class TokenTests(unittest.TestCase):
    def test_accepts_a_real_token(self):
        t = security.new_token()
        self.assertEqual(security.read_managed_token(t + "\n"), t)

    def test_refuses_weak_or_odd_tokens(self):
        for bad in ("", "\n", "short", "a" * 42, "a" * 129, "x" * 43 + " y", "a" * 42 + "/", "a" * 42 + "\u00e9"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                security.read_managed_token(bad)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ManagedLaunchTests(unittest.TestCase):
    """The real entry point as the Swift app starts it, in demo mode (no SSH, no network)."""

    def start(self, token_line: str):
        port = free_port()
        env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        p = subprocess.Popen([sys.executable, "-E", "-s", "-u", "-m", "vpnpanel", "--demo", "--managed", "--port", str(port)],
                             cwd=PANEL, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=env, text=True)
        p.stdin.write(token_line)
        p.stdin.flush()
        return p, port

    def get(self, port, path, cookie=None):
        for _ in range(50):                                     # wait for the server to listen
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                c.request("GET", path, headers={"Cookie": cookie} if cookie else {})
                r = c.getresponse()
                return r.status, r.read()
            except ConnectionRefusedError:
                time.sleep(0.1)
        self.fail("panel never listened")

    def test_token_from_stdin_and_exit_on_eof(self):
        token = security.new_token()
        p, port = self.start(token + "\n")
        try:
            self.assertEqual(self.get(port, "/api/glance")[0], 401)       # still gated
            status, body = self.get(port, "/api/glance", f"{security.cookie_name(port)}={token}")
            self.assertEqual(status, 200)
            self.assertIn(json.loads(body)["level"], ("starting", "ok", "pending"))
            p.stdin.close()                                    # the app quit or crashed
            p.wait(timeout=5)                                  # lifeline: the panel stops by itself
            out = p.stdout.read()
            self.assertIn("stopping", out)
            self.assertNotIn(token, out)                       # the token is never printed
        finally:
            if p.poll() is None:
                p.kill()
            p.stdout.close()

    def test_bad_token_refuses_to_start(self):
        p, _ = self.start("weak\n")
        try:
            self.assertEqual(p.wait(timeout=5), 2)
            self.assertIn("--managed", p.stdout.read())
        finally:
            p.stdin.close()
            p.stdout.close()


if __name__ == "__main__":
    unittest.main()
