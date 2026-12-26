"""The panel's health report must say what monthly-check.sh says. These tests pin each line's
OK and WARN text (copied from the script) and the script's order, using the real fixtures and
small edits to them for the warning cases."""

import copy
import json
import unittest
from pathlib import Path

from vpnpanel import monthly, serverfacts as sf
from vpnpanel.sources import FIXTURES

# The real script's output on 2026-12-26 (captured from ./server/monthly-check.sh vpn),
# level lines only, memory left out because it changes from second to second.
HOME = str(Path.home())    # the script prints real paths; the capture used /Users/me

SCRIPT_OUTPUT = """\
OK    wg-quick@wg0 is active
OK    1 peer(s) live, 1 in /etc/wireguard/wg0.conf
OK    exactly 1 MASQUERADE rule
OK    SSH (22) is accepted only on wg0
OK    INPUT ends in REJECT/DROP
OK    unattended-upgrades last ran 2026-12-26 06:41:04 UTC
OK    no security updates waiting (package lists from 2026-12-26 06:08 UTC)
OK    no reboot pending
OK    running the newest installed kernel (6.8.0-163-generic)
OK    no failed systemd units
INFO  1 error-level journal line(s) in 31 days (look: journalctl -p err --since '31 days ago')
OK    root disk 13% used
OK    wg-healthcheck.timer active, last run: success
OK    wg-traffic-check.timer active, last run: success
OK    AdGuardHome is active
OK    AdGuard Home resolves example.org on 10.8.0.1
OK    AdGuard Home blocks doubleclick.net
OK    DNS (53) and dashboard (80) are accepted only on wg0
OK    AdGuard Home v1.0.3 is the latest release
INFO  traffic on eth0, last 2 months (allowance: 1000 GB):
INFO  fail2ban sshd: Currently banned: 0  Total banned: 0{TWO_SPACES}
INFO  1 SSH key(s) authorized (should equal the devices you manage the server from)
== Mac
OK    the Mac's traffic leaves via the server (203.0.113.10)
OK    newest backup is 0 day(s) old (1 in /Users/me/vpn-backups): wg-backup-20261226-022350.tar.gz.age
OK    age key present (/Users/me/.config/age/vpn-backup.key), v1.4.0
== 0 warning(s)""".replace("{TWO_SPACES}", "  ")   # the script really ends that line with 2 spaces


def load(tier):
    return json.loads((FIXTURES / f"agent_{tier}.json").read_text())


def envelope(tier, d):
    return sf.parse_envelope(json.dumps(d), tier)


class MonthlyTests(unittest.TestCase):
    def setUp(self):
        self.st, self.sl = load("status"), load("slow")
        self.now = self.st["host_now"]

    def mac(self, **kw):
        base = dict(mac_ip="203.0.113.10", server_ip="203.0.113.10",
                    backups=[("wg-backup-20261226-022350.tar.gz.age", self.now - 5 * 3600)],
                    age_key=True, age_version="v1.4.0", now=self.now)
        base.update(kw)
        return monthly.MacFacts(**base)

    def lines(self, st=None, sl="same", reachable=True, **mac):
        return monthly.report(envelope("status", st or self.st), None if sl is None else envelope("slow", self.sl if sl == "same" else sl),
                              reachable, self.mac(**mac))

    def by_id(self, lines, id):
        return next(l for l in lines if l.id == id)

    def edited(self, fn, tier="status"):
        d = copy.deepcopy(self.st if tier == "status" else self.sl)
        fn(d["facts"])
        return d

    # -- the whole report ---------------------------------------------------------------------
    def test_matches_the_script_line_for_line(self):
        text = monthly.as_text("", self.lines())[1:]
        text = [t for t in text if not t.startswith("INFO  memory available")]
        self.assertEqual(text, SCRIPT_OUTPUT.replace("/Users/me", HOME).splitlines())

    def test_header(self):
        self.assertEqual(monthly.header(envelope("status", self.st)), "== Server: vpn-server, Ubuntu 24.04.5 LTS, up 11 hours, 17 minutes")

    def test_unreachable_is_one_warn_like_the_script(self):
        lines = self.lines(reachable=False)
        self.assertEqual([l.id for l in lines if l.section == "server"], ["ssh"])
        self.assertEqual(monthly.warnings(lines), 1)

    def test_slow_tier_missing_is_pending_not_counted(self):
        lines = self.lines(sl=None)
        pend = {l.id for l in lines if l.level == "pending"}
        self.assertEqual(pend, {"uu", "security_updates", "journal", "agh_resolves", "agh_blocks", "agh_version"})
        self.assertEqual(monthly.warnings(lines), 0)

    # -- each WARN text, as the script words it --------------------------------------------------
    def test_wg_down(self):
        st = self.edited(lambda f: f["units"].update(out=f["units"]["out"].replace(
            "Id=wg-quick@wg0.service\nLoadState=loaded\nActiveState=active", "Id=wg-quick@wg0.service\nLoadState=loaded\nActiveState=failed")))
        self.assertEqual(self.by_id(self.lines(st), "wg_active").text, "wg-quick@wg0 is NOT active (systemctl status wg-quick@wg0)")

    def test_peer_count_mismatch_and_unknown_peer(self):
        def f(x):
            x["wg_peers"]["out"] += "UNKNOWNpeerKeyBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
        lines = self.lines(self.edited(f))
        self.assertEqual(self.by_id(lines, "peers").text, "2 peer(s) live but 1 in /etc/wireguard/wg0.conf (a wg set that was never saved?)")
        self.assertEqual(self.by_id(lines, "peer_names").level, "warn")

    def test_duplicate_masquerade(self):
        st = self.edited(lambda f: f["ipt_nat_post"].update(out=f["ipt_nat_post"]["out"] + "-A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE\n"))
        self.assertEqual(self.by_id(self.lines(st), "masq").text, "2 MASQUERADE rules, expected 1 (Part 2.7 and 5.2: never iptables-restore then restart wg)")

    def test_ssh_open_outside_wg(self):
        rule = "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"
        st = self.edited(lambda f: f["ipt_input"].update(out=f["ipt_input"]["out"].replace("-A INPUT -j REJECT", rule + "\n-A INPUT -j REJECT")))
        self.assertEqual(self.by_id(self.lines(st), "ssh_wg_only").text, f"SSH accepted outside wg0: {rule}")

    def test_port_220_is_not_ssh(self):
        rule = "-A INPUT -p tcp -m tcp --dport 2200 -j ACCEPT"
        st = self.edited(lambda f: f["ipt_input"].update(out=f["ipt_input"]["out"].replace("-A INPUT -j REJECT", rule + "\n-A INPUT -j REJECT")))
        self.assertEqual(self.by_id(self.lines(st), "ssh_wg_only").level, "ok")

    def test_input_without_final_reject(self):
        st = self.edited(lambda f: f["ipt_input"].update(out=f["ipt_input"]["out"].replace("-A INPUT -j REJECT --reject-with icmp-host-prohibited\n", "")))
        self.assertEqual(self.by_id(self.lines(st), "input_final").level, "warn")

    def test_unattended_upgrades_stale(self):
        lines = self.lines(**{"now": self.now + 5 * 86400})
        self.assertEqual(self.by_id(lines, "uu").text,
                         "unattended-upgrades last ran 5 days ago (2026-12-26 06:41:04): systemctl list-timers 'apt-daily*'")

    def test_security_updates_and_total(self):
        apt = ("Listing...\nopenssh-server/noble-security 1:9.6p1-3ubuntu13.15 amd64 [upgradable from: x]\n"
               "systemd/noble-updates 255.4-1ubuntu8.12 amd64 [upgradable from: y]\n")
        sl = self.edited(lambda f: f["apt_upgradable"].update(out=apt), "slow")
        lines = self.lines(sl=sl)
        self.assertEqual(self.by_id(lines, "security_updates").text,
                         "1 security update(s) not installed yet (held back or phased?): apt list --upgradable")
        self.assertEqual(self.by_id(lines, "updates_total").text, "2 update(s) waiting in total: the monthly full-upgrade installs them (Part 6.3)")

    def test_reboot_pending_text(self):
        def f(x):
            x["reboot_required"] = True
            x["reboot_pkgs"] = "linux-image-6.8.0-170-generic\nlinux-base\n"
        self.assertEqual(self.by_id(self.lines(self.edited(f)), "reboot").text,
                         "reboot pending for: linux-image-6.8.0-170-generic linux-base (tonight's auto-reboot should take it, or reboot now: Part 6.3)")

    def test_newer_kernel_installed(self):
        st = self.edited(lambda f: f["boot_kernels"].append("6.8.0-170-generic"))
        self.assertEqual(self.by_id(self.lines(st), "kernel").text,
                         "running kernel 6.8.0-163-generic, newest installed is 6.8.0-170-generic: reboot")

    def test_failed_units_text(self):
        st = self.edited(lambda f: f["failed"].update(out="iperf3-lab.service loaded failed failed lab\nfoo.timer loaded failed failed x\n"))
        self.assertEqual(self.by_id(self.lines(st), "failed_units").text,
                         "failed units: iperf3-lab.service foo.timer (systemctl status <unit>; clear with systemctl reset-failed <unit>)")

    def test_disk_threshold(self):
        st = self.edited(lambda f: f["df"].update(out="  1B-blocks Used Avail Use%\n100 80 20  80%\n"))
        self.assertEqual(self.by_id(self.lines(st), "disk").text, "root disk 80% used: apt clean; journalctl --vacuum-size=200M")

    def _edit_unit(self, uid, old, new):
        # systemctl prints properties in its own order: edit inside that unit's block only.
        st = copy.deepcopy(self.st)
        blocks = st["facts"]["units"]["out"].split("\n\n")
        st["facts"]["units"]["out"] = "\n\n".join(b.replace(old, new) if f"Id={uid}\n" in b else b for b in blocks)
        return st

    def test_timer_failed_run(self):
        st = self._edit_unit("wg-healthcheck.service", "Result=success", "Result=exit-code")
        self.assertEqual(self.by_id(self.lines(st), "timer_wg-healthcheck").text,
                         "wg-healthcheck.timer active, last run: exit-code (journalctl -u wg-healthcheck.service)")

    def test_timer_not_installed_is_info(self):
        st = self._edit_unit("wg-traffic-check.timer", "LoadState=loaded", "LoadState=not-found")
        line = self.by_id(self.lines(st), "timer_wg-traffic-check")
        self.assertEqual((line.level, line.text), ("info", "wg-traffic-check.timer not installed (Part 6.2)"))

    def test_adguard_not_blocking(self):
        sl = self.edited(lambda f: f["dig_doubleclick"].update(out="142.250.70.46\n"), "slow")
        self.assertEqual(self.by_id(self.lines(sl=sl), "agh_blocks").text,
                         "doubleclick.net answered '142.250.70.46', expected 0.0.0.0 (protection off, or filter lists missing?)")

    def test_adguard_not_resolving(self):
        sl = self.edited(lambda f: f["dig_example"].update(out=";; communications error to 10.8.0.1#53: timed out\n"), "slow")
        self.assertEqual(self.by_id(self.lines(sl=sl), "agh_resolves").level, "warn")

    def test_adguard_update_available_and_lookup_failed(self):
        sl = self.edited(lambda f: f["agh_latest"].update(out="https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4"), "slow")
        self.assertEqual(self.by_id(self.lines(sl=sl), "agh_version").text,
                         "AdGuard Home v1.0.3 installed, v1.0.4 released: update it (Part 8.11)")
        sl = self.edited(lambda f: f["agh_latest"].update(rc=28, out=""), "slow")
        line = self.by_id(self.lines(sl=sl), "agh_version")
        self.assertEqual((line.level, line.text), ("info", "AdGuard Home v1.0.3 (couldn't look up the latest release)"))

    def test_no_adguard_no_adguard_lines(self):
        st = self.edited(lambda f: f.update(agh_installed=False))
        self.assertFalse([l for l in self.lines(st) if l.id.startswith("agh_")])

    # -- Mac part -------------------------------------------------------------------------------
    def test_exit_ip_mismatch(self):
        line = self.by_id(self.lines(mac_ip="203.0.113.50"), "exit_ip")
        self.assertEqual(line.text, "Mac's public IP is '203.0.113.50', the server's is '203.0.113.10' (tunnel off, or a split tunnel?)")

    def test_exit_ip_not_checked_yet_is_pending(self):
        self.assertEqual(self.by_id(self.lines(mac_ip=None), "exit_ip").level, "pending")
        self.assertEqual(self.by_id(self.lines(server_ip=None), "exit_ip").level, "pending")

    def test_exit_ip_tunnel_down_warns(self):
        self.assertEqual(self.by_id(self.lines(mac_ip=None, tunnel_up=False), "exit_ip").level, "warn")

    def test_backup_missing_and_old(self):
        self.assertEqual(self.by_id(self.lines(backups=[]), "backup").text, f"no backup in {HOME}/vpn-backups (run backup.sh)")
        old = [("wg-backup-old.tar.gz.age", self.now - 40 * 86400)]
        self.assertEqual(self.by_id(self.lines(backups=old), "backup").text, "newest backup is 40 days old (run backup.sh)")

    def test_age_key_missing(self):
        self.assertEqual(self.by_id(self.lines(age_key=False), "age_key").text,
                         f"age key {HOME}/.config/age/vpn-backup.key missing: restore it from your password manager")


if __name__ == "__main__":
    unittest.main()
