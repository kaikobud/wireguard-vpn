"""The security gate wired into the real HTTP server (demo source, random port, no network)."""

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from vpnpanel import audit, security
from vpnpanel.hub import Hub
from vpnpanel.server import PanelServer
from vpnpanel.sources import DemoSource


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.audit_patch = mock.patch.object(audit, "AUDIT_LOG", Path(cls.tmp.name) / "audit.log")
        cls.audit_patch.start()
        cls.token = security.new_token()
        cls.source = DemoSource(seed=1)
        cls.hub = Hub(cls.source)
        cls.srv = PanelServer(0, cls.token, cls.hub, cls.source)
        cls.port = cls.srv.port
        cls.cookie = f"{security.cookie_name(cls.port)}={cls.token}"
        cls.origin = f"http://127.0.0.1:{cls.port}"
        threading.Thread(target=cls.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.audit_patch.stop()
        cls.tmp.cleanup()

    def req(self, method, path, headers=None, body=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", host or f"127.0.0.1:{self.port}")
        for k, v in (headers or {}).items():
            c.putheader(k, v)
        if body is not None:
            c.putheader("Content-Length", str(len(body)))
        c.endheaders(body.encode() if body is not None else None)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def authed(self, extra=None):
        return {"Cookie": self.cookie, **(extra or {})}

    def post_headers(self, **over):
        h = {"Cookie": self.cookie, "Origin": self.origin, "X-Panel-Token": self.token,
             "Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"}
        h.update(over)
        return {k: v for k, v in h.items() if v is not None}

    # -- binding ----------------------------------------------------------------------------
    def test_binds_loopback_only(self):
        self.assertEqual(self.srv.server_address[0], "127.0.0.1")

    # -- sign-in ----------------------------------------------------------------------------
    def test_no_cookie_is_401(self):
        r, body = self.req("GET", "/")
        self.assertEqual(r.status, 401)
        self.assertIn(b"run.sh", body)
        self.assertEqual(self.req("GET", "/api/state")[0].status, 401)

    def test_wrong_signin_token_is_401(self):
        self.assertEqual(self.req("GET", "/?t=nope")[0].status, 401)

    def test_signin_sets_strict_cookie_and_strips_token(self):
        r, _ = self.req("GET", f"/?t={self.token}")
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/")
        sc = r.getheader("Set-Cookie")
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Strict", sc)

    def test_index_with_cookie_embeds_token(self):
        r, body = self.req("GET", "/", self.authed())
        self.assertEqual(r.status, 200)
        self.assertIn(self.token.encode(), body)
        self.assertNotIn(b"{{TOKEN}}", body)

    # -- DNS rebinding ----------------------------------------------------------------------
    def test_foreign_host_rejected_even_with_cookie(self):
        r, _ = self.req("GET", "/api/state", self.authed(), host=f"evil.example:{self.port}")
        self.assertEqual(r.status, 421)

    def test_localhost_host_accepted(self):
        r, _ = self.req("GET", "/api/state", self.authed(), host=f"localhost:{self.port}")
        self.assertEqual(r.status, 200)

    # -- CSRF -------------------------------------------------------------------------------
    def test_cross_site_fetch_metadata_rejected(self):
        for site in ("cross-site", "same-site"):
            r, _ = self.req("GET", "/api/state", self.authed({"Sec-Fetch-Site": site}))
            self.assertEqual(r.status, 403, site)

    def test_foreign_origin_rejected(self):
        r, _ = self.req("GET", "/api/state", self.authed({"Origin": "https://evil.example"}))
        self.assertEqual(r.status, 403)

    def test_post_without_panel_token_header(self):
        r, _ = self.req("POST", "/api/action/tunnel-connect", self.post_headers(**{"X-Panel-Token": None}), body="{}")
        self.assertEqual(r.status, 403)

    def test_post_without_origin(self):
        r, _ = self.req("POST", "/api/action/tunnel-connect", self.post_headers(Origin=None), body="{}")
        self.assertEqual(r.status, 403)

    def test_post_form_content_type_refused(self):
        # An HTML <form> can POST cross-site without preflight, but only as form/text content types.
        r, _ = self.req("POST", "/api/action/tunnel-connect", self.post_headers(**{"Content-Type": "text/plain"}), body="{}")
        self.assertEqual(r.status, 415)

    def test_preflight_never_succeeds(self):
        r, _ = self.req("OPTIONS", "/api/action/tunnel-connect",
                        {"Origin": self.origin, "Access-Control-Request-Method": "POST"})
        self.assertEqual(r.status, 405)
        self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))

    def test_valid_post_runs_action_and_audits(self):
        r, body = self.req("POST", "/api/action/tunnel-connect", self.post_headers(), body="{}")
        self.assertEqual(r.status, 200, body)
        self.assertTrue(json.loads(body)["ok"])
        log = audit.AUDIT_LOG.read_text()
        self.assertIn("\tdemo\ttunnel-connect\tok", log)
        self.assertEqual(audit.AUDIT_LOG.stat().st_mode & 0o777, 0o600)

    def test_glance_is_gated_and_renews_the_lease(self):
        self.assertEqual(self.req("GET", "/api/glance")[0].status, 401)
        self.assertEqual(self.req("GET", "/api/glance", self.authed(), host=f"evil.example:{self.port}")[0].status, 421)
        r, body = self.req("GET", "/api/glance", self.authed())
        self.assertEqual(r.status, 200)
        self.assertIn("level", json.loads(body))
        self.assertEqual(self.hub.watch_mode(), "background")

    def test_menubar_actions_are_labelled_in_the_audit_log(self):
        r, _ = self.req("POST", "/api/action/tunnel-connect", self.post_headers(**{"X-Panel-Client": "menubar"}), body="{}")
        self.assertEqual(r.status, 200)
        self.assertIn("\tdemo\ttunnel-connect (menu bar)\tok", audit.AUDIT_LOG.read_text())
        r, _ = self.req("POST", "/api/action/tunnel-connect", self.post_headers(**{"X-Panel-Client": "evil\tinjected"}), body="{}")
        self.assertNotIn("injected", audit.AUDIT_LOG.read_text())        # only the exact value counts

    def test_refresh_is_a_post_action_with_the_same_gate(self):
        r, _ = self.req("POST", "/api/action/refresh-server", self.post_headers(**{"X-Panel-Token": None}), body="{}")
        self.assertEqual(r.status, 403)                          # read-only, but still CSRF-protected
        r, body = self.req("POST", "/api/action/refresh-server", self.post_headers(), body="{}")
        self.assertEqual(r.status, 200, body)
        self.assertTrue(self.hub._wake.is_set())
        self.assertTrue(self.hub._hc_wake.is_set())             # Healthchecks refreshes too

    # -- Healthchecks ---------------------------------------------------------------
    def test_hc_retry_gate_unlatches_and_audits(self):
        hcl = self.source.healthchecks
        hcl.state, hcl.detail = "auth", "rejected"
        r, _ = self.req("POST", "/api/action/hc-retry", self.post_headers(**{"Origin": "https://evil.example"}), body="{}")
        self.assertEqual(r.status, 403)
        self.assertEqual(hcl.state, "auth")                     # a cross-site request changed nothing
        r, body = self.req("POST", "/api/action/hc-retry", self.post_headers(), body="{}")
        self.assertEqual(r.status, 200, body)
        self.assertEqual(hcl.state, "unknown")
        self.assertTrue(self.hub._hc_wake.is_set())
        self.assertIn("\tdemo\thc-retry\tok", audit.AUDIT_LOG.read_text())

    def test_snapshot_has_phase5_sections_without_secrets(self):
        r, body = self.req("GET", "/api/state", {"Cookie": self.cookie})
        s = json.loads(body)
        self.assertIn("speedtest", s)
        self.assertEqual(s["alerts"]["setup_cmd"].split()[:4], ["security", "add-generic-password", "-U", "-s"])
        self.assertNotIn("demo-read-only-key", body.decode())   # the key never reaches the browser

    # -- AdGuard --------------------------------------------------------------------
    def test_agh_block_validates_domain_and_never_calls_adguard_with_bad_input(self):
        fake = self.source.adguard._transport
        before = len(fake.calls)
        r, body = self.req("POST", "/api/action/agh-block", self.post_headers(),
                           body=json.dumps({"domain": "x.com^$dnsrewrite=6.6.6.6"}))
        self.assertEqual(r.status, 400, body)
        self.assertEqual(len(fake.calls), before)
        self.assertIn("not a valid domain", json.loads(body)["detail"])

    def test_agh_block_and_undo(self):
        r, body = self.req("POST", "/api/action/agh-block", self.post_headers(), body=json.dumps({"domain": "Ads.Test.org"}))
        self.assertEqual(r.status, 200, body)
        res = json.loads(body)
        self.assertEqual(res["rule"], "||ads.test.org^$important")
        self.assertIn("||ads.test.org^$important", self.source.adguard._transport.rules)
        self.assertIn("\tdemo\tagh-block ads.test.org\tok", audit.AUDIT_LOG.read_text())
        r, body = self.req("POST", "/api/action/agh-undo", self.post_headers(), body=json.dumps({"id": res["undo"]}))
        self.assertEqual(r.status, 200, body)
        self.assertNotIn("||ads.test.org^$important", self.source.adguard._transport.rules)
        r, body = self.req("POST", "/api/action/agh-undo", self.post_headers(), body=json.dumps({"id": res["undo"]}))
        self.assertEqual(r.status, 502)                          # an undo works once

    def test_agh_action_needs_the_csrf_header_too(self):
        r, _ = self.req("POST", "/api/action/agh-pause", self.post_headers(**{"X-Panel-Token": None}), body="{}")
        self.assertEqual(r.status, 403)

    def test_body_must_be_a_json_object(self):
        for b in ("not json", "[1,2]"):
            r, _ = self.req("POST", "/api/action/agh-block", self.post_headers(), body=b)
            self.assertEqual(r.status, 400, b)

    def test_querylog_route(self):
        r, _ = self.req("GET", "/api/adguard/querylog?search=", {"Host": f"127.0.0.1:{self.port}"})
        self.assertEqual(r.status, 401)                          # cookie required, like /api/state
        r, body = self.req("GET", "/api/adguard/querylog?search=doubleclick&limit=5", self.authed())
        self.assertEqual(r.status, 200, body)
        d = json.loads(body)
        self.assertTrue(d["rows"] and all("doubleclick" in row["domain"] for row in d["rows"]))
        r, body = self.req("GET", "/api/adguard/querylog?blocked=1", self.authed())
        self.assertTrue(all(row["blocked"] for row in json.loads(body)["rows"]))
        r, _ = self.req("GET", "/api/adguard/querylog?search=a%20b%27", self.authed())
        self.assertEqual(r.status, 400)

    def test_unknown_action(self):
        r, _ = self.req("POST", "/api/action/rm-rf", self.post_headers(), body="{}")
        self.assertEqual(r.status, 404)

    # -- headers, static, stream ------------------------------------------------------------
    def test_security_headers_everywhere(self):
        for path, h in (("/", {}), ("/api/state", self.authed()), ("/static/css/app.css", self.authed())):
            r, _ = self.req("GET", path, h)
            self.assertIn("frame-ancestors 'none'", r.getheader("Content-Security-Policy"), path)
            self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
            self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))

    def test_static_traversal_blocked(self):
        for p in ("/static/../vpnpanel/config.py", "/static/../../README.md", "/static/%2e%2e/run.sh"):
            self.assertEqual(self.req("GET", p, self.authed())[0].status, 404, p)

    def test_static_file(self):
        r, body = self.req("GET", "/static/js/main.js", self.authed())
        self.assertEqual(r.status, 200)
        self.assertTrue(r.getheader("Content-Type").startswith("text/javascript"))

    def test_sse_first_event(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("GET", "/api/stream", headers=self.authed())
        r = c.getresponse()
        self.assertEqual(r.getheader("Content-Type"), "text/event-stream")
        lines = []
        while not any(l.startswith(b"data: ") for l in lines):
            lines.append(r.fp.readline())
        data = json.loads(next(l for l in lines if l.startswith(b"data: "))[6:])
        self.assertEqual(data["mode"], "demo")
        c.close()

    # -- jobs ---------------------------------------------------------------------------
    def job_stream(self, job_id, last_id=None):
        """Read one job's SSE stream to its `end` event; returns [(event, id, data)]."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("GET", f"/api/job/{job_id}/stream", headers=self.authed({"Last-Event-ID": str(last_id)} if last_id else {}))
        r = c.getresponse()
        self.assertEqual(r.status, 200)
        events, cur = [], {}
        while True:
            line = r.fp.readline().decode().rstrip("\n")
            if line.startswith(("event: ", "id: ", "data: ")):
                k, v = line.split(": ", 1)
                cur[k] = v
            elif line == "" and cur:
                events.append((cur.get("event"), cur.get("id"), json.loads(cur.get("data", "null"))))
                if cur.get("event") == "end":
                    break
                cur = {}
        c.close()
        return events

    def test_job_endpoints_are_behind_the_csrf_gate(self):
        for path in ("/api/job/plan", "/api/job/start"):
            r, _ = self.req("POST", path, self.post_headers(**{"X-Panel-Token": None}), body='{"kind":"reboot"}')
            self.assertEqual(r.status, 403, path)
            r, _ = self.req("POST", path, self.post_headers(Origin="https://evil.example"), body='{"kind":"reboot"}')
            self.assertEqual(r.status, 403, path)
        self.assertEqual(self.req("GET", "/api/job/0123456789ab/stream")[0].status, 401)     # no cookie

    def test_job_plan_start_stream(self):
        self.source.stream_delay = 0
        self.hub.tick_fast()
        r, body = self.req("POST", "/api/job/plan", self.post_headers(), body='{"kind":"rm-rf"}')
        self.assertEqual(r.status, 400)
        r, body = self.req("POST", "/api/job/plan", self.post_headers(), body='{"kind":"monthly-check"}')
        self.assertEqual(r.status, 200, body)
        plan = json.loads(body)["plan"]
        self.assertEqual((plan["tier"], plan["commands"]), ("read", ["./server/monthly-check.sh vpn"]))
        r, body = self.req("POST", "/api/job/start", self.post_headers(), body=json.dumps({"plan": plan["id"]}))
        self.assertEqual(r.status, 200, body)
        job = json.loads(body)["job"]
        r, _ = self.req("POST", "/api/job/start", self.post_headers(), body=json.dumps({"plan": plan["id"]}))
        self.assertEqual(r.status, 409)                                           # single use
        events = self.job_stream(job["id"])
        lines = [(i, d) for e, i, d in events if e == "line"]
        self.assertEqual(lines[0][0], "1")
        self.assertEqual([int(i) for i, _ in lines], list(range(1, len(lines) + 1)))   # ids = line numbers
        final = [d for e, _, d in events if e == "job"][-1]
        self.assertEqual((final["state"], final["result"]), ("ok", "monthly check: 0 warning(s)"))
        # A reconnect with Last-Event-ID gets only what came after it.
        again = [int(i) for e, i, _ in self.job_stream(job["id"], last_id=len(lines) - 3) if e == "line"]
        self.assertEqual(again, [len(lines) - 2, len(lines) - 1, len(lines)])
        snap = json.loads(self.req("GET", "/api/state", self.authed())[1])
        self.assertIsNone(snap["jobs"]["running"])
        self.assertEqual(snap["jobs"]["recent"][0]["id"], job["id"])

    def test_job_stream_unknown(self):
        self.assertEqual(self.req("GET", "/api/job/0123456789ab/stream", self.authed())[0].status, 404)
        self.assertEqual(self.req("GET", "/api/job/../../stream", self.authed())[0].status, 404)


if __name__ == "__main__":
    unittest.main()
