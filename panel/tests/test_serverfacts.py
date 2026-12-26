"""Parsers for the agent's JSON, against output captured from the real server (keys and home IP masked)."""

import json
import unittest

from vpnpanel import serverfacts as sf
from vpnpanel.sources import FIXTURES


def env(tier: str) -> sf.Envelope:
    return sf.parse_envelope((FIXTURES / f"agent_{tier}.json").read_text(), tier)


class EnvelopeTests(unittest.TestCase):
    def test_real_tiers_parse(self):
        for t in ("live", "status", "slow"):
            e = env(t)
            self.assertEqual(e.tier, t)
            self.assertGreater(e.host_now, 1.79e9)

    def test_rejects_wrong_tier_version_and_garbage(self):
        text = (FIXTURES / "agent_live.json").read_text()
        with self.assertRaises(ValueError):
            sf.parse_envelope(text, "status")                     # asked for status, got live
        d = json.loads(text)
        d["agent"] = 99
        with self.assertRaisesRegex(ValueError, "reinstall"):
            sf.parse_envelope(json.dumps(d), "live")
        with self.assertRaisesRegex(ValueError, "not JSON"):
            sf.parse_envelope("Permission denied (publickey).", "live")

    def test_out_treats_failure_as_empty(self):
        self.assertEqual(sf.out({"rc": 0, "out": "x"}), "x")
        self.assertEqual(sf.out({"rc": 1, "out": "partial", "err": "boom"}), "")
        self.assertEqual(sf.out(None), "")                       # tool not installed


class TextFormatTests(unittest.TestCase):
    def setUp(self):
        self.st = env("status").facts

    def test_systemctl_show_blocks(self):
        u = sf.parse_systemctl_show(sf.out(self.st["units"]))
        self.assertEqual(u["wg-quick@wg0.service"]["ActiveState"], "active")
        self.assertEqual(u["wg-healthcheck.timer"]["SubState"], "waiting")
        self.assertEqual(u["wg-healthcheck.service"]["Result"], "success")
        self.assertEqual(len(u), 11)

    def test_systemd_timestamp(self):
        self.assertEqual(sf.systemd_ts("Sat 2026-12-26 07:30:03 UTC"), 1798270203.0)
        self.assertIsNone(sf.systemd_ts(""))
        self.assertIsNone(sf.systemd_ts("n/a"))

    def test_df(self):
        d = sf.parse_df(sf.out(self.st["df"]))
        self.assertEqual(d.pct, 13)
        self.assertEqual(d.size, 19682557952)

    def test_free_and_meminfo(self):
        avail, total = sf.parse_free_m(sf.out(self.st["free"]))
        self.assertEqual(total, 961)
        self.assertTrue(500 < avail < total)
        total_kb, avail_kb = sf.parse_meminfo_kb(env("live").facts["meminfo"])
        self.assertEqual(total_kb, 984520)

    def test_fail2ban_tree(self):
        rows = sf.parse_fail2ban(sf.out(self.st["fail2ban"]))
        self.assertIn(("Currently banned:", "0"), rows)
        self.assertEqual(sf.fail2ban_bans(sf.out(self.st["fail2ban"]))["total"], 0)

    def test_wg_kv(self):
        tr = sf.parse_wg_kv(sf.out(env("live").facts["wg_transfer"]))
        (key, (rx, tx)), = tr.items()
        self.assertTrue(key.startswith("MASKED"))
        self.assertGreater(int(tx), int(rx))                     # server sends more than it receives

    def test_wan_and_wg_addr(self):
        self.assertEqual(sf.wan_iface(sf.out(self.st["route_default"])), "eth0")
        self.assertEqual(sf.wg_ipv4(sf.out(self.st["wg_addr"])), "10.8.0.1")   # line has a '\\' continuation

    def test_kernel_version_sort(self):
        # String sort would call -9 newer than -10; sort -V (and we) don't.
        self.assertEqual(sf.newest_kernel(["6.8.0-9-generic", "6.8.0-10-generic"]), "6.8.0-10-generic")
        self.assertEqual(sf.newest_kernel(["6.8.0-106-generic", "6.8.0-163-generic"]), "6.8.0-163-generic")
        self.assertEqual(sf.newest_kernel([]), "")

    def test_apt_counts_like_grep(self):
        text = ("Listing...\n"
                "openssh-server/noble-updates,noble-security 1:9.6p1-3ubuntu13.15 amd64 [upgradable from: 1:9.6p1-3ubuntu13.14]\n"
                "systemd/noble-updates 255.4-1ubuntu8.12 amd64 [upgradable from: 255.4-1ubuntu8.11]\n")
        self.assertEqual(sf.apt_counts(text), (2, 1))
        self.assertEqual(sf.parse_apt_upgradable(text)[0].name, "openssh-server")
        self.assertEqual(sf.apt_counts(sf.out(env("slow").facts["apt_upgradable"])), (0, 0))   # "Listing..." only

    def test_vnstat_month_and_days(self):
        m = sf.parse_vnstat(sf.out(self.st["vnstat_m"]))
        self.assertEqual(set(m), {"eth0", "ens4", "wg0"})
        p = m["eth0"]["periods"][-1]
        self.assertEqual((p.year, p.month, p.day), (2026, 12, None))
        d = sf.parse_vnstat(sf.out(self.st["vnstat_d"]))
        self.assertEqual(d["eth0"]["periods"][0].day, 25)
        self.assertEqual(sf.parse_vnstat("not json"), {})

    def test_uu_epoch(self):
        self.assertEqual(sf.uu_epoch("2026-12-26 06:41:04,357 INFO Starting unattended upgrades script"), 1798267264.0)
        self.assertIsNone(sf.uu_epoch(None))


class ViewTests(unittest.TestCase):
    def test_live_view_names_peers_from_status(self):
        names = env("status").facts["wg_conf"]["names"]
        v = sf.live_view(env("live"), names)
        self.assertEqual([p["name"] for p in v["peers"]], ["mac"])
        self.assertEqual(v["peers"][0]["endpoint"], "203.0.113.7:32558")
        self.assertEqual(sf.live_view(env("live"), {})["peers"][0]["name"], "?")    # unknown device

    def test_status_view(self):
        e = env("status")
        v = sf.status_view(e, e.host_now)
        self.assertEqual(v["kernel"], {"running": "6.8.0-163-generic", "newest": "6.8.0-163-generic", "installed": 2})
        self.assertEqual(v["masquerade"], 1)
        self.assertEqual(v["agh"]["version"], "v1.0.3")
        timer = next(s for s in v["services"] if s["id"] == "wg-healthcheck.timer")
        self.assertEqual(timer["result"], "success")
        self.assertIsNotNone(timer["next"])

    def test_traffic_counts_like_wg_traffic_check(self):
        e = env("status")
        t = sf.status_view(e, e.host_now)["traffic"]
        self.assertEqual(t["count"], "both")                       # TRAFFIC_COUNT=both on the server
        self.assertEqual(t["used"], t["rx"] + t["tx"])
        self.assertEqual(t["cap_bytes"], 1000 * 10**9)              # decimal GB, like the check script
        self.assertEqual(len(t["days"]), 31)
        self.assertIsNone(t["days"][0])                             # vnStat started on the 25th

    def test_projection_uses_time_since_vnstat_started(self):
        # 10 GB in the 1 day since vnStat was created, on the 16th of a 30-day month (15 days left):
        # straight line = 10 + 10/day * 14.5 days... not 10 GB / 15.5 days of a month it never saw.
        now = 1_781_611_200.0                                      # 2026-06-16 12:00 UTC
        vm = {"created": now - 86400, "periods": [sf.Period(2026, 6, None, 4 * 10**9, 6 * 10**9)]}
        t = sf.traffic_view(vm, None, {"TRAFFIC_COUNT": "both", "TRAFFIC_CAP_GB": "1000"}, now, "eth0")
        self.assertAlmostEqual(t["projected"] / 1e9, 10 + 10 * 14.5, delta=0.1)
        self.assertEqual(t["basis_days"], 1.0)

    def test_tx_only_count(self):
        now = 1_781_611_200.0
        vm = {"created": 0, "periods": [sf.Period(2026, 6, None, 4, 6)]}
        self.assertEqual(sf.traffic_view(vm, None, {"TRAFFIC_COUNT": "tx"}, now, "eth0")["used"], 6)

    def test_slow_view(self):
        v = sf.slow_view(env("slow"))
        self.assertEqual(v["agh_latest"], "v1.0.3")
        self.assertEqual(v["server_ip"], "203.0.113.10")
        self.assertEqual(v["updates"]["total"], 0)
        self.assertEqual(v["journal"]["count"], 1)


if __name__ == "__main__":
    unittest.main()
