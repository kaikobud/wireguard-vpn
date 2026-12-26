"""panel/settings.json: defaults match the guide, bad values stop the panel instead of reaching a
command line, and every server command is wrapped as root the same way."""

import json
import shlex
import tempfile
import unittest
from pathlib import Path

from vpnpanel import commands, config


class SettingsTests(unittest.TestCase):
    def load(self, obj):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "settings.json"
            p.write_text(obj if isinstance(obj, str) else json.dumps(obj))
            return config.load_settings(p)

    def test_defaults_are_the_guides_names(self):
        s = config.load_settings(Path("/nonexistent/settings.json"))
        self.assertEqual((s["tunnel"], s["ssh_host"], s["server_public_ip"]), ("wg-vpn", "vpn", None))

    def test_valid_overrides(self):
        s = self.load({"tunnel": "my-vpn", "ssh_host": "vpn2", "here_label": " Home ", "server_label": "Frankfurt",
                       "server_public_ip": "203.0.113.7"})
        self.assertEqual((s["tunnel"], s["ssh_host"], s["here_label"], s["server_public_ip"]),
                         ("my-vpn", "vpn2", "Home", "203.0.113.7"))

    def test_option_injection_and_junk_refused(self):
        for bad in ({"ssh_host": "-oProxyCommand=evil"}, {"tunnel": "-x"}, {"ssh_host": "vpn; rm -rf /"},
                    {"tunnel": "a b"}, {"ssh_host": ""}, {"tunnel": 5}, {"here_label": "<script>"},
                    {"server_label": "x" * 25}, {"server_public_ip": "not-an-ip"}, {"server_public_ip": "::1"},
                    {"unknown": 1}, [1, 2], "{broken"):
            with self.subTest(bad=bad), self.assertRaises(config.SettingsError):
                self.load(bad)


class AsRootTests(unittest.TestCase):
    def test_every_remote_command_is_one_quoted_argument(self):
        for name, (cmd, _) in {**commands.REMOTE, **commands.STREAM_REMOTE}.items():
            wrapped = commands.as_root(cmd)
            with self.subTest(name=name):
                self.assertEqual(shlex.split(wrapped), ["sudo", "-n", "sh", "-c", cmd])


if __name__ == "__main__":
    unittest.main()
