"""The server agent's secret-handling helpers, tested on the Mac.

The agent is a script (no .py, runs as root on the server), so it's loaded from its file. Only the
pure helpers are tested here; the tiers themselves were run on the real server, where a grep for
the real private key and PSK in every tier's output found 0 matches.
"""

import importlib.machinery
import importlib.util
import json
import unittest

from vpnpanel import config

AGENT = config.PANEL_DIR / "server" / "vpnpanel-agent"


def load_agent():
    loader = importlib.machinery.SourceFileLoader("vpnpanel_agent", str(AGENT))
    spec = importlib.util.spec_from_loader("vpnpanel_agent", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


FAKE_PRIV = "SECRETprivateKeyDoNotLeakAAAAAAAAAAAAAAAAAAA="
FAKE_PSK = "SECRETpresharedKeyDoNotLeakBBBBBBBBBBBBBBBBB="
WG_CONF = f"""[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = {FAKE_PRIV}
PostUp = iptables -A FORWARD -i wg0 -o eth0 -j ACCEPT

### Client mac
[Peer]
PublicKey = MACpublicKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
PresharedKey = {FAKE_PSK}
AllowedIPs = 10.8.0.2/32

[Peer]
PublicKey = NONAMEpublicKeyDDDDDDDDDDDDDDDDDDDDDDDDDDDD=
AllowedIPs = 10.8.0.3/32
"""
MONITOR_ENV = """# comment
HC_UP_URL=https://hc-ping.com/SECRET-uuid-1
HC_TRAFFIC_URL="https://hc-ping.com/SECRET-uuid-2"
WAN_IF=eth0
TRAFFIC_CAP_GB=1000
TRAFFIC_COUNT=both
TRAFFIC_WARN_PCT=80
EXTRA_UNITS=AdGuardHome
"""


class AgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = load_agent()

    def test_wg_conf_facts_only_public(self):
        f = self.a.wg_conf_facts(WG_CONF)
        self.assertEqual(f["peer_sections"], 2)
        self.assertEqual(f["names"], {"MACpublicKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=": "mac"})   # unnamed peer: no entry
        blob = json.dumps(f)
        self.assertNotIn(FAKE_PRIV, blob)
        self.assertNotIn(FAKE_PSK, blob)
        self.assertNotIn("SECRET", blob)

    def test_missing_conf(self):
        self.assertEqual(self.a.wg_conf_facts(None), {"exists": False, "peer_sections": 0, "names": {}})

    def test_monitor_env_whitelist(self):
        f = self.a.monitor_env_facts(MONITOR_ENV)
        self.assertEqual(f, {"WAN_IF": "eth0", "TRAFFIC_CAP_GB": "1000", "TRAFFIC_COUNT": "both",
                             "TRAFFIC_WARN_PCT": "80", "EXTRA_UNITS": "AdGuardHome"})
        self.assertNotIn("hc-ping", json.dumps(f))

    def test_wg_ipv4(self):
        line = "4: wg0    inet 10.8.0.1/24 scope global wg0\\       valid_lft forever preferred_lft forever\n"
        self.assertEqual(self.a.wg_ipv4(line), "10.8.0.1")
        self.assertIsNone(self.a.wg_ipv4(""))

    def test_never_calls_wg_dump(self):
        # `wg show <if> dump` prints the private key and PSKs; the agent must not even read them.
        src = AGENT.read_text()
        code = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn('"dump"', code)
        self.assertNotIn("show', 'dump", code)

    def test_tier_names_are_the_only_input(self):
        self.assertEqual(set(self.a.TIERS), {"live", "status", "slow"})
        self.assertEqual(self.a.main(["vpnpanel-agent", "rm -rf /"]), 2)
        self.assertEqual(self.a.main(["vpnpanel-agent"]), 2)


if __name__ == "__main__":
    unittest.main()
