"""The menu-bar view: one small JSON object built from the full snapshot.

Why a separate view instead of letting the Swift app read /api/state:
- **One brain.** The overall verdict ("All OK" / "2 warnings" / "Tunnel off") is decided here, in
  Python, from the same check lines as the page and `monthly-check.sh`. The Swift app only draws
  what it is told, so the menu bar can never disagree with the panel.
- **Testable.** A pure function over a dict: unit tests feed it snapshots, no app needed.
- **Small.** The full snapshot carries sparklines, query stats and job logs (~10 KB); the menu
  needs a few hundred bytes every 10 s.
"""

from __future__ import annotations

from typing import Any

GB = 1e9

# What the menu bar shows, in priority order. "starting" and "pending" are honest "don't know yet"
# states: before the first checks have run, "All OK" would be a guess.
LEVELS = ("starting", "down", "warn", "pending", "ok")


def _verdict(s: dict[str, Any]) -> tuple[str, str]:
    summary = s.get("summary") or {}
    warn, pending = summary.get("warn", 0), summary.get("pending", 0)
    tunnel = s.get("tunnel") or {}
    if not s.get("ready"):
        return "starting", "Starting…"
    if not tunnel.get("connected"):
        state = tunnel.get("state") or "Disconnected"
        return "down", "Tunnel connecting…" if state == "Connecting" else "Tunnel off"
    if warn:
        return "warn", f"{warn} warning{'s' if warn != 1 else ''}"
    if pending:
        return "pending", "Checking…"
    return "ok", "All OK"


def _traffic(s: dict[str, Any]) -> dict[str, Any] | None:
    t = ((s.get("server") or {}).get("status") or {}).get("traffic")
    if not t or not t.get("cap_bytes"):
        return None
    return {"used_gb": round(t["used"] / GB, 1), "cap_gb": t["cap_gb"],
            "pct": round(100 * t["used"] / t["cap_bytes"], 1),
            "projected_gb": round(t["projected"] / GB, 1) if t.get("projected") is not None else None,
            "warn_pct": t.get("warn_pct")}


def _adguard(s: dict[str, Any]) -> dict[str, Any] | None:
    a = s.get("adguard") or {}
    if not a:
        return None
    status, stats = a.get("status") or {}, a.get("stats") or {}
    return {"state": a.get("state"),                  # ok / auth / no_key / unreachable ... (see adguard.py)
            "protection": status.get("protection"),
            "paused_until": status.get("paused_until"),
            "blocked_pct": stats.get("blocked_pct"),
            "queries": stats.get("queries")}


def glance(s: dict[str, Any], resumed: bool = False) -> dict[str, Any]:
    level, title = _verdict(s)
    summary = s.get("summary") or {}
    tunnel = s.get("tunnel") or {}
    rate = s.get("rate_mbps") or {}
    running = (s.get("jobs") or {}).get("running")
    cfg = s.get("config") or {}
    return {
        "level": level,
        "title": title,
        "mode": s.get("mode"),
        # Names come from the panel's config, so the app has nothing of its own to configure.
        "labels": {"tunnel": cfg.get("tunnel"), "here": cfg.get("here_label") or "Mac",
                   "server": cfg.get("server_label") or "VPN server"},
        "summary": {k: summary.get(k, 0) for k in ("ok", "warn", "info", "pending")},
        # Each warning keeps its exact text (same words as monthly-check.sh) and the card it opens.
        "warnings": [{"text": c["text"], "card": c.get("card"), "cmd": c.get("cmd")}
                     for c in s.get("checks", []) if c.get("level") == "warn"],
        "tunnel": {"connected": bool(tunnel.get("connected")), "state": tunnel.get("state"),
                   "since": tunnel.get("since")},
        "rtt_ms": s.get("rtt_ms"),
        "rate_mbps": {"down": rate.get("down"), "up": rate.get("up")},
        # With the tunnel down the last handshake age is history, not health: don't show it as current.
        "handshake_age_s": (s.get("handshake") or {}).get("age_s") if tunnel.get("connected") else None,
        "ssh_ok": (s.get("ssh") or {}).get("ok"),
        "checked_at": ((s.get("server") or {}).get("at") or {}).get("status"),
        "traffic": _traffic(s),
        "adguard": _adguard(s),
        "job": {"title": running["title"], "tier": running["tier"]} if running else None,
        "now": s.get("now"),
        "resumed": resumed,       # collector was idle until this call: the data is old, ask again soon
    }
