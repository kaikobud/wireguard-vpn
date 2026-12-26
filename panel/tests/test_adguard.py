"""AdGuard Home: parsers (on captured fixtures), rule safety, undo, the auth latch, the transport."""

import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from vpnpanel import adguard
from vpnpanel.adguard import AdGuard, AghError, RuleChange
from vpnpanel.commands import CommandResult

FIX = Path(__file__).parent / "fixtures"


def fixture(name):
    return json.loads((FIX / f"agh_{name}.json").read_text())


class FakeTransport:
    """Records calls; answers from a queue of (status, body) or raises."""

    def __init__(self, answers=None):
        self.answers = list(answers or [])
        self.calls = []

    def __call__(self, name, method, path, query, body):
        self.calls.append((name, method, path, query, body))
        a = self.answers.pop(0) if self.answers else (200, b"{}")
        if isinstance(a, Exception):
            raise a
        status, payload = a
        return status, payload if isinstance(payload, bytes) else json.dumps(payload).encode()


class ParserTests(unittest.TestCase):
    def test_status_protecting(self):
        st = adguard.parse_status(fixture("status"), 1000.0)
        self.assertTrue(st["protection"])
        self.assertIsNone(st["paused_until"])
        self.assertTrue(st["version"].startswith("v"))
        self.assertIn("10.8.0.1", st["dns"])

    def test_status_paused_gives_absolute_end(self):
        d = {**fixture("status"), "protection_enabled": False, "protection_disabled_duration": 90_000}
        st = adguard.parse_status(d, 1000.0)
        self.assertFalse(st["protection"])
        self.assertEqual(st["paused_until"], 1090.0)

    def test_status_off_without_timer(self):
        d = {**fixture("status"), "protection_enabled": False, "protection_disabled_duration": 0}
        self.assertIsNone(adguard.parse_status(d, 1000.0)["paused_until"])

    def test_status_garbage(self):
        with self.assertRaises(AghError):
            adguard.parse_status({"hello": 1}, 0)

    def test_stats(self):
        raw = fixture("stats")
        s = adguard.parse_stats(raw)
        self.assertEqual(s["queries"], raw["num_dns_queries"])
        self.assertAlmostEqual(s["blocked_pct"], raw["num_blocked_filtering"] / raw["num_dns_queries"] * 100, places=1)
        self.assertEqual(len(s["hourly"]), len(raw["dns_queries"]))
        self.assertTrue(all(set(e) == {"name", "count"} for e in s["top_blocked"]))
        self.assertGreaterEqual(s["top_blocked"][0]["count"], s["top_blocked"][-1]["count"])
        self.assertEqual(s["avg_ms"], round(raw["avg_processing_time"] * 1000, 1))

    def test_stats_zero_queries_has_no_percentage(self):
        s = adguard.parse_stats({"num_dns_queries": 0, "num_blocked_filtering": 0})
        self.assertIsNone(s["blocked_pct"])
        self.assertEqual(s["hourly"], [])

    def test_filtering_and_staleness(self):
        raw = fixture("filtering")
        enabled = [f for f in raw["filters"] if f["enabled"]]
        upd = adguard._iso_epoch(enabled[0]["last_updated"])
        fresh = adguard.parse_filtering(raw, upd + 3600)
        self.assertEqual(fresh["stale"], [])
        self.assertEqual(fresh["rules_total"], sum(f["rules_count"] for f in enabled))
        old = adguard.parse_filtering(raw, upd + 3 * 24 * 3600)
        self.assertEqual(old["stale"], [enabled[0]["name"]])

    def test_filtering_go_zero_time_is_never(self):
        self.assertIsNone(adguard._iso_epoch("0001-01-01T00:00:00Z"))
        self.assertEqual(adguard._iso_epoch("2026-12-26T06:02:11.512331417Z"), 1798264931.512331)

    def test_filtering_user_rules_skip_comments_and_blanks(self):
        d = {**fixture("filtering"), "user_rules": ["! comment", "# also", "", "||a.com^$important"]}
        self.assertEqual(adguard.parse_filtering(d, 0)["user_rules"], ["||a.com^$important"])

    def test_version(self):
        v = adguard.parse_version(fixture("version"))
        self.assertTrue(v["checked"])
        self.assertTrue(v["new_version"].startswith("v"))
        self.assertFalse(adguard.parse_version({"disabled": True})["checked"])

    def test_querylog(self):
        raw = fixture("querylog")
        ql = adguard.parse_querylog(raw, {1: "AdGuard DNS filter"})
        self.assertEqual(len(ql["rows"]), len(raw["data"]))
        blocked = [r for r in ql["rows"] if r["blocked"]]
        self.assertTrue(blocked, "fixture should contain blocked queries")
        self.assertTrue(all(r["rule"] for r in blocked))
        self.assertTrue(all(r["t"] and r["domain"] and not r["domain"].endswith(".") for r in ql["rows"]))
        self.assertIn(blocked[0]["list"], ("AdGuard DNS filter", "custom rules"))

    def test_querylog_custom_rule_list_zero(self):
        d = {"data": [{"question": {"name": "x.com", "type": "A"}, "reason": "NotFilteredWhiteList",
                       "rules": [{"filter_list_id": 0, "text": "@@||x.com^$important"}], "time": "2026-12-26T08:00:00Z"}]}
        r = adguard.parse_querylog(d)["rows"][0]
        self.assertEqual(r["list"], "custom rules")
        self.assertTrue(r["allowed"])
        self.assertFalse(r["blocked"])

    def test_querylog_query_validation(self):
        q = adguard.querylog_query("doubleclick", True, 9999)
        self.assertEqual(q["limit"], 200)
        self.assertEqual(q["search"], "doubleclick")
        self.assertIn("FilteredBlackList", q["reason"])
        self.assertNotIn("search", adguard.querylog_query("", False, 50))
        for bad in ("a b", "x&limit=1", "x'y", "<script>", "a" * 65, "é.com"):
            with self.assertRaises(ValueError, msg=bad):
                adguard.querylog_query(bad, False, 50)


class DomainTests(unittest.TestCase):
    def test_valid_and_normalized(self):
        self.assertEqual(adguard.normalize_domain(" Ads.Example.COM. "), "ads.example.com")
        self.assertEqual(adguard.normalize_domain("_dmarc.example.org"), "_dmarc.example.org")
        self.assertEqual(adguard.normalize_domain("bücher.de"), "xn--bcher-kva.de")

    def test_rule_injection_refused(self):
        """Anything that could add a modifier, a second rule, or a wildcard must not pass."""
        for bad in ("x.com^$dnsrewrite=1.2.3.4", "a.com\n||b.com^", "a.com\r\n@@||b.com^", "a b.com", "*.x.com",
                    "|x.com", "x.com/path", "x.com$important", "@@x.com", "localhost", "-a.com", "a-.com",
                    "a" * 64 + ".com", "x." * 130 + "com", "", "1.2.3.4/8", "x.com#", "x..com"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                adguard.normalize_domain(bad)

    def test_rule_text_matches_dashboard(self):
        self.assertEqual(adguard.block_rule("a.com"), "||a.com^$important")
        self.assertEqual(adguard.allow_rule("a.com"), "@@||a.com^$important")


class RuleChangeTests(unittest.TestCase):
    def test_block_new(self):
        c = adguard.change_rules(["# mine", "||x.org^"], "a.com", "block")
        self.assertEqual(c.new, ["# mine", "||x.org^", "||a.com^$important"])
        self.assertEqual(c.added, ("||a.com^$important",))
        self.assertEqual(c.removed, ())

    def test_block_replaces_allow(self):
        c = adguard.change_rules(["@@||a.com^$important"], "a.com", "block")
        self.assertEqual(c.new, ["||a.com^$important"])
        self.assertEqual(c.removed, ("@@||a.com^$important",))

    def test_noop_when_present(self):
        c = adguard.change_rules(["@@||a.com^$important"], "a.com", "unblock")
        self.assertEqual((c.added, c.removed), ((), ()))

    def test_undo_keeps_rules_added_since(self):
        c = adguard.change_rules(["@@||a.com^$important"], "a.com", "block")
        later = c.new + ["||other.net^$important"]               # added in the dashboard meanwhile
        self.assertEqual(adguard.undo_rules(later, c), ["||other.net^$important", "@@||a.com^$important"])

    def test_undo_when_rule_already_gone(self):
        c = RuleChange("||a.com^$important", ["||a.com^$important"], ("||a.com^$important",), ())
        self.assertEqual(adguard.undo_rules([], c), [])


class GuardTests(unittest.TestCase):
    def test_401_latches_and_stops_calling(self):
        t = FakeTransport([(401, b"")])
        forgot = []
        agh = AdGuard(t, forget=lambda: forgot.append(1))
        with self.assertRaises(AghError) as e:
            agh.call("status")
        self.assertEqual(e.exception.kind, "auth")
        self.assertTrue(agh.blocked)
        for _ in range(5):                                       # a polling loop keeps trying...
            with self.assertRaises(AghError):
                agh.call("stats")
        self.assertEqual(len(t.calls), 1)                        # ...but only one request ever left
        agh.retry()
        self.assertEqual(forgot, [1])                            # Keychain re-read on the next call
        self.assertFalse(agh.blocked)
        agh.call("status")
        self.assertEqual(len(t.calls), 2)

    def test_403_and_429_latch(self):
        for code in (403, 429):
            agh = AdGuard(FakeTransport([(code, b"")]))
            with self.assertRaises(AghError):
                agh.call("status")
            self.assertTrue(agh.blocked, code)

    def test_concurrent_calls_make_one_failed_login(self):
        """Hub loop + a query-log request at the same moment: still only one bad attempt."""
        gate = threading.Event()

        class Slow(FakeTransport):
            def __call__(self, *a):
                gate.wait(2)
                return super().__call__(*a)
        t = Slow([(401, b"")] * 5)
        agh = AdGuard(t)
        threads = [threading.Thread(target=lambda: self.assertRaises(AghError, agh.call, "status")) for _ in range(4)]
        for th in threads:
            th.start()
        gate.set()
        for th in threads:
            th.join()
        self.assertEqual(len(t.calls), 1)

    def test_no_creds_latches(self):
        agh = AdGuard(FakeTransport([AghError("no-creds", "missing")]))
        with self.assertRaises(AghError):
            agh.call("status")
        self.assertEqual(agh.state, "no-creds")
        self.assertTrue(agh.blocked)

    def test_unreachable_and_500_do_not_latch(self):
        agh = AdGuard(FakeTransport([AghError("unreachable", "timeout"), (500, b"boom"), (302, b"")]))
        for kind in ("unreachable", "error", "error"):
            with self.assertRaises(AghError) as e:
                agh.call("status")
            self.assertEqual(e.exception.kind, kind)
            self.assertFalse(agh.blocked)

    def test_plain_text_ok_body(self):
        self.assertIsNone(AdGuard(FakeTransport([(200, b"OK\n")])).call("protection", body={"enabled": True}))

    def test_unknown_endpoint_is_a_programming_error(self):
        with self.assertRaises(KeyError):
            AdGuard(FakeTransport()).call("/control/anything")


class WriteTests(unittest.TestCase):
    @staticmethod
    def engine(lag_polls=0, never=False):
        """A fake AdGuard whose filter engine picks up new rules only after `lag_polls` check_host
        calls (like the real ~0.5 s rebuild), or never."""
        st = {"stored": ["||keep.net^"], "live": ["||keep.net^"], "polls": 0, "clock": 0.0}

        def transport(name, method, path, query, body):
            if name == "filtering":
                return 200, json.dumps({"filters": [], "user_rules": st["stored"]}).encode()
            if name == "set_rules":
                st["stored"], st["polls"] = body["rules"], 0
                return 200, b"OK"
            if name == "check_host":
                st["polls"] += 1
                if st["polls"] > lag_polls and not never:
                    st["live"] = list(st["stored"])
                hits = [r for r in st["live"] if query["name"] in r]
                return 200, json.dumps({"reason": "FilteredBlackList" if hits else "NotFilteredNotFound",
                                        "rules": [{"filter_list_id": 0, "text": r} for r in hits]}).encode()
            return 200, b"{}"

        def sleep(sec):
            st["clock"] += sec
        return transport, st, sleep

    def test_block_then_undo_round_trip(self):
        transport, st, sleep = self.engine()
        agh = AdGuard(transport, clock=lambda: st["clock"], sleep=sleep)
        r = agh.set_domain("Tracker.Example.com", "block")
        self.assertEqual(r["rule"], "||tracker.example.com^$important")
        self.assertEqual(st["stored"], ["||keep.net^", "||tracker.example.com^$important"])
        self.assertEqual(r["active_s"], 0.0)
        u = agh.apply_undo(r["undo"])
        self.assertTrue(u["ok"])
        self.assertEqual(st["stored"], ["||keep.net^"])
        self.assertIsNotNone(u["active_s"])
        self.assertFalse(agh.apply_undo(r["undo"])["ok"])        # one undo per change

    def test_waits_for_the_engine_to_use_the_rule(self):
        transport, st, sleep = self.engine(lag_polls=3)          # live: ~0.5 s after set_rules returns
        r = AdGuard(transport, clock=lambda: st["clock"], sleep=sleep).set_domain("a.com", "block")
        self.assertEqual(r["active_s"], 0.8)                      # 3 polls missed, 0.25 s apart
        self.assertIn("active in DNS after 0.8 s", r["detail"])

    def test_engine_timeout_is_reported_not_hidden(self):
        transport, st, sleep = self.engine(never=True)
        r = AdGuard(transport, clock=lambda: st["clock"], sleep=sleep).set_domain("a.com", "block")
        self.assertIsNone(r["active_s"])
        self.assertIn("didn't use it within 8 s", r["detail"])
        self.assertTrue(r["undo"])                                # stored, so it can still be undone

    def test_set_domain_refuses_bad_input_before_any_request(self):
        t = FakeTransport()
        with self.assertRaises(ValueError):
            AdGuard(t).set_domain("x.com^$dnsrewrite=1.2.3.4", "block")
        self.assertEqual(t.calls, [])

    def test_read_back_mismatch_is_an_error(self):
        t = FakeTransport([(200, {"filters": [], "user_rules": []}), (200, b"OK"), (200, {"filters": [], "user_rules": []})])
        with self.assertRaises(AghError):
            AdGuard(t).set_domain("a.com", "block")

    def test_pause_sends_fixed_duration_and_undo_resumes(self):
        t = FakeTransport()
        agh = AdGuard(t)
        r = agh.pause(10)
        self.assertEqual(t.calls[-1][4], {"enabled": False, "duration": 600_000})
        agh.apply_undo(r["undo"])
        self.assertEqual(t.calls[-1][4], {"enabled": True})

    def test_undo_expires(self):
        now = [1000.0]
        store = adguard.UndoStore(lambda: now[0])
        uid = store.put(adguard.Undo("protection", "x"))
        now[0] += 601
        self.assertIsNone(store.pop(uid))


class _Stub(BaseHTTPRequestHandler):
    """A mini AdGuard Home: /control/login sets agh_session, other /control/* need it, logout ends it."""
    seen: list = []
    sessions: set = set()
    password = "s3cret pass"

    def _send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookie(self):
        c = self.headers.get("Cookie") or ""
        return c.split("=", 1)[1] if c.startswith("agh_session=") else None

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        _Stub.seen.append((self.path, self.headers.get("Cookie"), self.headers.get("Authorization")))
        if self.path == "/control/login":
            if body == {"name": "me", "password": _Stub.password}:
                tok = f"tok{len(_Stub.sessions) + 1}"
                _Stub.sessions.add(tok)
                return self._send(200, b"OK", [("Set-Cookie", f"agh_session={tok}; Path=/; HttpOnly; SameSite=Lax")])
            return self._send(400, b"invalid username or password")
        self.do_GET()

    def do_GET(self):
        if self.command == "GET":
            _Stub.seen.append((self.path, self.headers.get("Cookie"), self.headers.get("Authorization")))
        if self.path == "/control/logout":
            _Stub.sessions.discard(self._cookie())
            return self._send(302, b"", [("Location", "/login.html")])
        if self._cookie() not in _Stub.sessions:
            return self._send(401, b"")
        if self.path.startswith("/control/redirect"):
            return self._send(302, b"", [("Location", f"http://127.0.0.1:{self.server.server_address[1]}/elsewhere")])
        self._send(200, json.dumps({"path": self.path}).encode())

    def log_message(self, *a):
        pass


class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        _Stub.seen.clear()
        _Stub.sessions.clear()
        _Stub.password = "s3cret pass"
        self.kc_reads = []

    def runner(self, found=True):
        def run(name):
            self.kc_reads.append(name)
            if not found:
                return CommandResult(name, 44, "", "The specified item could not be found in the keychain.", 0)
            if name == "keychain_agh_account":
                return CommandResult(name, 0, 'keychain: "/x"\nattributes:\n    "acct"<blob>="me"\n    "svce"<blob>="vpnpanel-adguard"\n', "", 0)
            return CommandResult(name, 0, "s3cret pass\n", "", 0)
        return run

    def get(self, t, path="/control/status", query=None):
        return t("status", "GET", path, query, None)

    def test_keychain_account_parser(self):
        self.assertEqual(adguard.parse_keychain_account('    "acct"<blob>="me"\n'), "me")
        self.assertIsNone(adguard.parse_keychain_account('    "acct"<blob>=<NULL>\n'))

    def test_one_login_then_session_cookie_no_basic_auth(self):
        t = adguard.LiveTransport(self.runner(), base_url=self.base)
        for _ in range(3):
            self.assertEqual(self.get(t, "/control/querylog", {"search": "a.com", "reason": ["X", "Y"]})[0], 200)
        self.assertEqual(t.logins, 1)
        self.assertEqual([p for p, _, _ in _Stub.seen].count("/control/login"), 1)
        self.assertEqual(_Stub.seen[-1][0], "/control/querylog?search=a.com&reason=X&reason=Y")
        self.assertEqual(_Stub.seen[-1][1], "agh_session=tok1")
        self.assertTrue(all(a is None for _, _, a in _Stub.seen))       # never Basic auth
        self.assertEqual(self.kc_reads.count("keychain_agh_password"), 1)

    def test_expired_session_relogs_once_and_retries(self):
        t = adguard.LiveTransport(self.runner(), base_url=self.base)
        self.get(t)
        _Stub.sessions.clear()                                           # AdGuard forgot the session
        self.assertEqual(self.get(t)[0], 200)
        self.assertEqual(t.logins, 2)

    def test_wrong_password_is_one_login_and_401(self):
        _Stub.password = "something else"
        t = adguard.LiveTransport(self.runner(), base_url=self.base)
        self.assertEqual(self.get(t)[0], 401)                            # 400 from /login -> 401 for the guard
        self.assertEqual(t.logins, 1)
        agh = AdGuard(adguard.LiveTransport(self.runner(), base_url=self.base))
        for _ in range(4):
            with self.assertRaises(AghError):
                agh.call("status")
        self.assertEqual([p for p, _, _ in _Stub.seen].count("/control/login"), 2)   # 1 above + 1 here

    def test_logout_ends_the_session(self):
        t = adguard.LiveTransport(self.runner(), base_url=self.base)
        self.get(t)
        self.assertEqual(_Stub.sessions, {"tok1"})
        t.logout()
        self.assertEqual(_Stub.sessions, set())

    def test_proxy_settings_are_ignored(self):
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "no_proxy": ""}):
            t = adguard.LiveTransport(self.runner(), base_url=self.base)
            self.assertEqual(self.get(t)[0], 200)

    def test_redirect_not_followed_so_cookie_stays_put(self):
        t = adguard.LiveTransport(self.runner(), base_url=self.base)
        self.assertEqual(self.get(t, "/control/redirect")[0], 302)
        self.assertNotIn("/elsewhere", [p for p, _, _ in _Stub.seen])

    def test_missing_keychain_item(self):
        t = adguard.LiveTransport(self.runner(found=False), base_url=self.base)
        with self.assertRaises(AghError) as e:
            self.get(t)
        self.assertEqual(e.exception.kind, "no-creds")
        self.assertEqual(_Stub.seen, [])

    def test_password_never_in_errors(self):
        t = adguard.LiveTransport(self.runner(), base_url="http://127.0.0.1:9")    # nothing listens
        with self.assertRaises(AghError) as e:
            self.get(t)
        self.assertEqual(e.exception.kind, "unreachable")
        self.assertNotIn("s3cret", str(e.exception))

    def test_forget_logs_in_again_with_a_fresh_keychain_read(self):
        t = adguard.LiveTransport(self.runner(), base_url=self.base)
        self.get(t)
        self.get(t)
        t.forget()
        self.get(t)
        self.assertEqual(t.logins, 2)
        self.assertEqual(self.kc_reads.count("keychain_agh_password"), 2)


if __name__ == "__main__":
    unittest.main()
