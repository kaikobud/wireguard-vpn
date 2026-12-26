"""One test per security check (the pure functions; test_server.py tests them wired together)."""

import unittest

from vpnpanel import security

P = 8765


class HostTests(unittest.TestCase):
    """DNS rebinding: only our exact host:port is accepted."""

    def test_allowed(self):
        self.assertTrue(security.host_ok("127.0.0.1:8765", P))
        self.assertTrue(security.host_ok("localhost:8765", P))
        self.assertTrue(security.host_ok("LOCALHOST:8765", P))

    def test_rebinding_hostname_rejected(self):
        self.assertFalse(security.host_ok("evil.example:8765", P))
        self.assertFalse(security.host_ok("127.0.0.1.nip.io:8765", P))

    def test_wrong_port_or_missing(self):
        self.assertFalse(security.host_ok("127.0.0.1", P))
        self.assertFalse(security.host_ok("127.0.0.1:80", P))
        self.assertFalse(security.host_ok(None, P))
        self.assertFalse(security.host_ok("", P))


class OriginTests(unittest.TestCase):
    def test_ours(self):
        self.assertTrue(security.origin_ok("http://127.0.0.1:8765", P, required=True))
        self.assertTrue(security.origin_ok("http://localhost:8765", P, required=True))

    def test_foreign(self):
        for o in ("https://evil.example", "http://127.0.0.1:3000", "null", "http://127.0.0.1:8765.evil.example"):
            self.assertFalse(security.origin_ok(o, P, required=False), o)

    def test_missing(self):
        self.assertTrue(security.origin_ok(None, P, required=False))     # same-origin GET
        self.assertFalse(security.origin_ok(None, P, required=True))     # POST must say where it's from


class FetchSiteTests(unittest.TestCase):
    def test_values(self):
        self.assertTrue(security.fetch_site_ok("same-origin"))
        self.assertTrue(security.fetch_site_ok("none"))
        self.assertTrue(security.fetch_site_ok(None))
        self.assertFalse(security.fetch_site_ok("cross-site"))
        self.assertFalse(security.fetch_site_ok("same-site"))           # e.g. a localhost:3000 dev server


class TokenTests(unittest.TestCase):
    def test_random_and_long(self):
        a, b = security.new_token(), security.new_token()
        self.assertNotEqual(a, b)
        self.assertGreaterEqual(len(a), 43)

    def test_compare(self):
        t = security.new_token()
        self.assertTrue(security.token_eq(t, t))
        self.assertFalse(security.token_eq(t[:-1], t))
        self.assertFalse(security.token_eq(None, t))
        self.assertFalse(security.token_eq("", t))


class CookieTests(unittest.TestCase):
    def test_roundtrip(self):
        t = security.new_token()
        header = security.set_cookie_header(t, P)
        self.assertIn("HttpOnly", header)
        self.assertIn("SameSite=Strict", header)
        self.assertEqual(security.cookie_token(header.split(";")[0], P), t)

    def test_other_port_cookie_ignored(self):
        self.assertIsNone(security.cookie_token("vpnpanel_9999=abc", P))

    def test_garbage(self):
        self.assertIsNone(security.cookie_token(None, P))
        self.assertIsNone(security.cookie_token('x="unterminated', P))


class HeaderTests(unittest.TestCase):
    def test_no_cors_and_strict_csp(self):
        h = security.SECURITY_HEADERS
        self.assertNotIn("Access-Control-Allow-Origin", h)
        self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline", h["Content-Security-Policy"])


if __name__ == "__main__":
    unittest.main()
