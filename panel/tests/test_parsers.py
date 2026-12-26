"""Parsers against output captured from the real Mac and server (tests/fixtures, keys masked)."""

import unittest
from datetime import datetime

from vpnpanel import parsers
from vpnpanel.sources import FIXTURES


def fx(name: str) -> str:
    return (FIXTURES / name).read_text()


class ScutilTests(unittest.TestCase):
    def test_connected(self):
        s = parsers.parse_scutil_status(fx("scutil_connected.txt"))
        self.assertEqual(s.state, "Connected")
        self.assertTrue(s.connected)
        self.assertEqual(s.interface, "utun6")
        self.assertEqual(s.since, datetime(2026, 12, 26, 2, 9, 23))

    def test_disconnected(self):
        # Captured for real with `scutil --nc stop <tunnel>` (then reconnected from the panel).
        s = parsers.parse_scutil_status(fx("scutil_disconnected.txt"))
        self.assertEqual(s.state, "Disconnected")
        self.assertFalse(s.connected)
        self.assertIsNone(s.interface)
        self.assertEqual(s.since, datetime(2026, 12, 26, 12, 30, 37))

    def test_empty_output(self):
        s = parsers.parse_scutil_status("")
        self.assertEqual(s.state, "Unknown")
        self.assertFalse(s.connected)


class PingTests(unittest.TestCase):
    def test_reply(self):
        self.assertAlmostEqual(parsers.parse_ping_ms(fx("ping_ok.txt")), 81.475)

    def test_tunnel_down_is_none(self):
        self.assertIsNone(parsers.parse_ping_ms(fx("ping_tunnel_down.txt")))

    def test_loss_is_none(self):
        # This fixture is the 6.6 private-range REJECT answering: an ICMP error, not an echo reply.
        self.assertIsNone(parsers.parse_ping_ms(fx("ping_loss.txt")))


class NetstatTests(unittest.TestCase):
    def test_tunnel_counters(self):
        self.assertEqual(parsers.parse_iface_bytes(fx("netstat_ibn.txt"), "utun6"), (76602413, 64708075))

    def test_interface_with_address_column(self):
        # en0's <Link#> row has a MAC address in the Address column; counting from the right still works.
        self.assertEqual(parsers.parse_iface_bytes(fx("netstat_ibn.txt"), "en0"), (42312191810, 2742286835))

    def test_missing_interface(self):
        self.assertIsNone(parsers.parse_iface_bytes(fx("netstat_ibn.txt"), "utun99"))

    def test_prefix_is_not_a_match(self):
        self.assertIsNone(parsers.parse_iface_bytes(fx("netstat_ibn.txt"), "utun"))


class HandshakeTests(unittest.TestCase):
    def test_parse(self):
        hs = parsers.parse_latest_handshakes(fx("wg_latest_handshakes.txt"))
        self.assertEqual(len(hs), 1)
        self.assertEqual(hs[0][1], 1798265517)

    def test_age(self):
        self.assertEqual(parsers.handshake_age_s(1798265517, 1798265637.4), 120)

    def test_never(self):
        hs = parsers.parse_latest_handshakes(fx("wg_latest_handshakes_never.txt"))
        self.assertIsNone(parsers.handshake_age_s(hs[0][1], 1798265637))

    def test_garbage_lines_ignored(self):
        self.assertEqual(parsers.parse_latest_handshakes("Unable to access interface: No such device\n"), [])


class Ipv4Tests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(parsers.parse_ipv4("203.0.113.10"), "203.0.113.10")
        self.assertEqual(parsers.parse_ipv4(" 203.0.113.10\n"), "203.0.113.10")

    def test_rejects_non_ip(self):
        # e.g. a captive portal or error page instead of the bare address
        self.assertIsNone(parsers.parse_ipv4("<html>502 Bad Gateway</html>"))
        self.assertIsNone(parsers.parse_ipv4(""))
        self.assertIsNone(parsers.parse_ipv4("2001:db8::1"))


if __name__ == "__main__":
    unittest.main()
