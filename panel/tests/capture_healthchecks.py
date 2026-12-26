"""Capture real Healthchecks.io answers as a test/demo fixture: `python3 -E -s -m tests.capture_healthchecks`
(run in panel/, with the read-only key in the Keychain item vpnpanel-healthchecks).

Writes tests/fixtures/hc_capture.json = {"captured_at", "checks": <GET /checks/>, "flips": {key: <GET flips> = {"flips": [...]}}}.
Masking, allowlist style (anything not listed is dropped, so a new API field can't leak in):
- unique_key -> a fixed fake (it identifies my check for anyone holding a read-only key);
- badge_url and desc dropped (the badge URL embeds a project badge key);
- refuses to write anything if the answer has read-write-only fields (ping URLs = secrets).
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

from vpnpanel import healthchecks as hc
from vpnpanel.commands import LocalRunner

OUT = Path(__file__).parent / "fixtures" / "hc_capture.json"
KEEP = ("name", "slug", "tags", "grace", "n_pings", "status", "started", "last_ping", "next_ping",
        "manual_resume", "methods", "timeout", "schedule", "tz", "unique_key", "last_duration")


def main() -> int:
    runner = LocalRunner()
    r = runner.run("keychain_hc_key")
    if not r.ok or not r.stdout.strip():
        print(f"no Keychain item {hc.KEYCHAIN_SERVICE}", file=sys.stderr)
        return 1
    key = r.stdout.rstrip("\n")
    t = hc.LiveTransport()
    st, raw = t("/checks/", key)
    if st != 200:
        print(f"/checks/: HTTP {st}", file=sys.stderr)
        return 1
    checks = json.loads(raw)
    if any(f in c for c in checks["checks"] for f in hc.RW_ONLY_FIELDS):
        print("refusing: the answer has read-write-only fields (ping URLs). Use the read-only key.", file=sys.stderr)
        return 2
    out_checks, flips = [], {}
    for i, c in enumerate(checks["checks"]):
        fake = hashlib.sha1(f"vpnpanel-demo-check-{i}".encode()).hexdigest()
        st, raw = t(f"/checks/{c['unique_key']}/flips/", key)
        if st != 200:
            print(f"flips for check {i}: HTTP {st}", file=sys.stderr)
            return 1
        flips[fake] = {"flips": [{"timestamp": f["timestamp"], "up": f["up"]} for f in json.loads(raw)["flips"]]}
        out_checks.append({k: (fake if k == "unique_key" else c[k]) for k in KEEP if k in c})
    del key
    text = json.dumps({"captured_at": time.time(), "checks": {"checks": out_checks}, "flips": flips}, indent=1)
    real = [c.get("unique_key") for c in checks["checks"]]
    assert not any(k and k in text for k in real), "a real unique_key survived masking"
    OUT.write_text(text + "\n")
    print(f"wrote {OUT.name}: {len(out_checks)} checks, {sum(len(v['flips']) for v in flips.values())} flips")
    for c in out_checks:
        print(f"  {c['name']}: {c['status']}, last ping {c.get('last_ping')}, flips {len(flips[c['unique_key']]['flips'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
