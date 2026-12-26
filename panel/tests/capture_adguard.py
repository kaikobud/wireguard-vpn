"""Capture AdGuard Home API answers as test fixtures, with my browsing history replaced.

    cd panel && python3 -E -s -m tests.capture_adguard

The query log and the top-domain lists are my browsing history. The fixtures keep the real *shape*
(fields, types, reasons, timings, list ids, rule syntax) but every real domain is mapped to a
generic public one (blocked -> well-known ad/tracker domains, others -> popular sites), answer IPs
go to documentation ranges (RFC 5737), and the client stays 10.8.0.2 (the tunnel address, not my
home IP). The mapping is consistent across files, so stats and log agree.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from vpnpanel import adguard, commands

OUT = Path(__file__).parent / "fixtures"
ADS = ["doubleclick.net", "googleadservices.com", "app-measurement.com", "googlesyndication.com", "adservice.google.com",
       "ads.yahoo.com", "scorecardresearch.com", "adnxs.com", "criteo.com", "taboola.com", "outbrain.com",
       "amazon-adsystem.com", "metrics.icloud.com", "graph.facebook.com", "pixel.wp.com", "ad.doubleclick.net",
       "stats.g.doubleclick.net", "browser.sentry-cdn.com", "bat.bing.com", "analytics.tiktok.com"]
SITES = ["github.com", "api.github.com", "www.apple.com", "gateway.icloud.com", "www.google.com", "fonts.gstatic.com",
         "en.wikipedia.org", "news.ycombinator.com", "www.youtube.com", "i.ytimg.com", "pypi.org", "files.pythonhosted.org",
         "docs.python.org", "stackoverflow.com", "www.bbc.co.uk", "time.apple.com", "mesu.apple.com", "www.cloudflare.com",
         "registry.npmjs.org", "slack.com", "zoom.us", "www.reddit.com", "duckduckgo.com", "mail.google.com",
         "outlook.office365.com", "objects.githubusercontent.com", "update.code.visualstudio.com", "brew.sh",
         "formulae.brew.sh", "ghcr.io", "www.theguardian.com", "www.npr.org", "ifconfig.me", "example.org",
         "push.apple.com", "configuration.apple.com", "ocsp.apple.com", "www.wikipedia.org", "web.whatsapp.com",
         "cdn.jsdelivr.net"]
KEEP = {"doubleclick.net", "example.org", "ifconfig.me"}   # the panel's own test queries: real and harmless


INFRA = {"adguardteam.github.io", "cloudflare-dns.com", "dns.cloudflare.com", "dns.quad9.net", "github.com"}
HOST_RE = re.compile(r"(?<![\w.-])((?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]+)(?![\w-])")


def allowed_host(h: str, fakes: set[str]) -> bool:
    return h in fakes or h in INFRA or bool(re.fullmatch(r"site\d+\.example", h)) or h.endswith(".txt")


class Masker:
    def __init__(self) -> None:
        self.map: dict[str, str] = {d: d for d in KEEP}
        self.ads, self.sites = iter(a for a in ADS if a not in KEEP), iter(s for s in SITES if s not in KEEP)
        self.ips: dict[str, str] = {}
        self.n = 0

    def domain(self, d: str, blocked: bool) -> str:
        key = d.rstrip(".").lower()
        if key not in self.map:
            self.n += 1
            self.map[key] = next(self.ads if blocked else self.sites, None) or f"site{self.n}.example"
        return self.map[key]

    def ip(self, v: str) -> str:
        try:
            a = ipaddress.ip_address(v)
        except ValueError:
            return self.domain(v, False) if "." in v else v        # CNAME targets
        if a.is_unspecified or str(a).startswith("10.8.0."):
            return v
        if v not in self.ips:
            k = len(self.ips)
            self.ips[v] = f"2001:db8::{k + 1:x}" if a.version == 6 else f"{('192.0.2', '198.51.100', '203.0.113')[k % 3]}.{k // 3 + 10}"
        return self.ips[v]

    def text(self, s: str) -> str:
        """Replace any already-mapped real domain inside a rule text."""
        for real, fake in sorted(self.map.items(), key=lambda kv: -len(kv[0])):
            s = s.replace(real, fake)
        return s


def mask_querylog(d: dict[str, Any], m: Masker) -> dict[str, Any]:
    for e in d.get("data", []):
        blocked = e.get("reason") in adguard.BLOCKED_REASONS
        q = e.get("question", {})
        q["name"] = m.domain(q.get("name", ""), blocked)
        q.pop("unicode_name", None)
        for key in ("answer", "original_answer"):
            for a in e.get(key) or []:
                if isinstance(a.get("value"), str):
                    a["value"] = m.ip(a["value"])
        # Filter-list rules can be wildcard patterns (||beacons*.example^) that don't contain the
        # queried name, so a substring replace would miss them: rebuild the rule from the masked name.
        for r in e.get("rules") or []:
            if r.get("text"):
                r["text"] = ("@@" if r["text"].startswith("@@") else "") + f"||{q['name']}^"
        e.pop("client_info", None)
        e["client"] = "10.8.0.2"
        e.pop("ecs", None)
    return d


def mask_stats(d: dict[str, Any], m: Masker) -> dict[str, Any]:
    for key, blocked in (("top_blocked_domains", True), ("top_queried_domains", False)):
        d[key] = [{m.domain(k, blocked): v for k, v in e.items()} for e in d.get(key, [])]
    d["top_clients"] = [{"10.8.0.2": v for v in e.values()} for e in d.get("top_clients", [])][:1]
    return d


def main() -> None:
    runner = commands.LocalRunner()
    t = adguard.LiveTransport(runner.run)
    agh = adguard.AdGuard(t, t.forget)
    raw = {
        "status": agh.call("status"),
        "stats": agh.call("stats"),
        "filtering": agh.call("filtering"),
        "version": agh.call("version", body={"recheck_now": False}),
        "querylog": agh.call("querylog", query={"limit": 80}),
    }
    m = Masker()
    mask_querylog(raw["querylog"], m)        # first, so blocked domains map to ad domains
    mask_stats(raw["stats"], m)
    raw["filtering"]["user_rules"] = []
    for name, d in raw.items():
        text = json.dumps(d, indent=1, ensure_ascii=False)
        # Final guard: no domain that was in the real data may survive (except the harmless ones).
        # Final guard, an allowlist: every hostname left in the file must be a stand-in or known
        # infrastructure. Anything else might be from my history, so nothing is written.
        leaked = {h for h in HOST_RE.findall(text.lower()) if not allowed_host(h, set(m.map.values()))}
        if leaked:
            raise SystemExit(f"{name}: {len(leaked)} unexpected hostname(s) survived masking; not writing")
        (OUT / f"agh_{name}.json").write_text(text + "\n")
        print(f"wrote fixtures/agh_{name}.json ({len(text)} bytes)")
    print(f"masked {len(m.map) - len(KEEP)} domains, {len(m.ips)} IPs")


if __name__ == "__main__":
    main()
