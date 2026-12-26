"""`./panel/run.sh --parity`: prove the panel's health report says what monthly-check.sh says.

Runs both against the live server, one right after the other, and prints the script's lines with a
marker per line:
    =  identical
    ≈  only numbers differ, and only on lines that change by themselves (memory, uptime)
    ≠  different: a bug in monthly.py (or the script changed): exit code 1
The script's indented detail rows (wg-status table, vnStat months) aren't health lines and are skipped.
"""

from __future__ import annotations

import difflib
import re
import subprocess
import sys

from . import config, monthly
from .hub import Hub
from .sources import LiveSource

SCRIPT = config.PANEL_DIR.parent / "server" / "monthly-check.sh"
VOLATILE = ("== Server:", "INFO  memory available:")      # may differ in numbers between two runs


def panel_lines() -> list[str]:
    src = LiveSource()
    try:
        hub = Hub(src)
        hub.tick_fast()
        hub.tick_slow()          # first tick runs all three agent tiers + exit IP + age version
        s = hub.snapshot()
    finally:
        src.close()
    lines = [monthly.Line(**c) for c in s["checks"]]
    return monthly.as_text(s["header"], lines)


def script_lines() -> list[str]:
    p = subprocess.run([str(SCRIPT), config.SSH_HOST], capture_output=True, text=True, timeout=120,
                       cwd=SCRIPT.parent, stdin=subprocess.DEVNULL)
    return [l for l in p.stdout.splitlines() if not l.startswith("      ")]


def compare(script: list[str], panel: list[str]) -> tuple[list[str], int]:
    norm = lambda ls: [re.sub(r"\d+", "#", l.rstrip()) for l in ls]
    rows, bad = [], 0
    sm = difflib.SequenceMatcher(a=norm(script), b=norm(panel), autojunk=False)
    for op, a0, a1, b0, b1 in sm.get_opcodes():
        if op == "equal":
            for a, b in zip(script[a0:a1], panel[b0:b1]):
                if a.rstrip() == b.rstrip():
                    rows.append(f"  =  {a}")
                elif a.startswith(VOLATILE):
                    rows.append(f"  ≈  {a}\n        panel: {b}")
                else:
                    rows.append(f"  ≠  {a}\n        panel: {b}")
                    bad += 1
        else:
            for a in script[a0:a1]:
                rows.append(f"  ≠  {a}\n        panel: (no such line)")
                bad += 1
            for b in panel[b0:b1]:
                rows.append(f"  ≠  (script has no such line)\n        panel: {b}")
                bad += 1
    return rows, bad


def main() -> int:
    print("running the panel's checks (agent live + status + slow)...", flush=True)
    panel = panel_lines()
    print(f"running {SCRIPT.relative_to(config.PANEL_DIR.parent)} {config.SSH_HOST}...\n", flush=True)
    script = script_lines()
    rows, bad = compare(script, panel)
    print("\n".join(rows))
    same = sum(r.startswith("  =") for r in rows)
    approx = sum(r.startswith("  ≈") for r in rows)
    print(f"\n{len(rows)} lines: {same} identical, {approx} differ only in live numbers, {bad} different")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
