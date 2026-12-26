"""AdGuard Home over its HTTP API at http://10.8.0.1 (port 80, reachable only through the tunnel).

Layers, each one testable on its own:
- **Transport** (`LiveTransport`): one HTTP request, with an AdGuard session (login from the macOS
  Keychain once per launch; see the class for why not Basic auth). Plain HTTP
  is fine here because the only path to 10.8.0.1 is inside WireGuard, which already encrypts and
  authenticates every packet; TLS would protect the same hop twice.
- **Guard** (`AdGuard`): an endpoint registry (callers pass a *name*, never a path), one request at a
  time, and a latch: after a 401/403/429 it stops calling until `retry()`. AdGuard Home locks an IP
  out for `block_auth_min` (15 min) after `auth_attempts` (5) failures, and that lockout would hit
  the dashboard too. A panel that retried every 15 s would lock me out within a minute.
- **Parsers**: AdGuard JSON -> the small dicts the cards render. Pure, tested against real captures.
- **Rules**: block/unblock with the same rule text as the dashboard, plus an undo that reverses
  only the panel's own change (the dashboard's undo restores the whole old list).
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Literal
from urllib.parse import urlencode, urlsplit

from . import config

BASE_URL = f"http://{config.SERVER_WG_IP}"
KEYCHAIN_SERVICE = "vpnpanel-adguard"
SETUP_CMD = (f'security add-generic-password -U -s {KEYCHAIN_SERVICE} -a <AdGuard username> '
             f'-l "vpnpanel: AdGuard Home {config.SERVER_WG_IP}" -w')
MAX_RESPONSE = 4 * 1024 * 1024        # a 500-row query log is ~400 kB; anything far bigger is wrong
TIMEOUT_S = 6.0

# name -> (method, path). The only AdGuard Home endpoints the panel ever calls.
ENDPOINTS: dict[str, tuple[str, str]] = {
    "status": ("GET", "/control/status"),
    "stats": ("GET", "/control/stats"),
    "filtering": ("GET", "/control/filtering/status"),
    # POST but read-only: {"recheck_now": false} returns AdGuard's cached answer (it asks the
    # update server at most once in several hours).
    "version": ("POST", "/control/version.json"),
    "querylog": ("GET", "/control/querylog"),
    "protection": ("POST", "/control/protection"),
    "set_rules": ("POST", "/control/filtering/set_rules"),
    # Read-only: asks the *running* filter engine what it would do with a name, without sending a
    # DNS query (so nothing lands in the query log or stats). Used to verify a rule change.
    "check_host": ("GET", "/control/filtering/check_host"),
}
APPLY_TIMEOUT_S = 8.0       # set_rules returns before AdGuard has rebuilt its engine (~0.5 s measured
                            # with ~209k list rules on 1 vCPU); wait up to this long for it to take effect

State = Literal["unknown", "ok", "no-creds", "auth", "unreachable", "error"]
LATCHING: frozenset[str] = frozenset({"no-creds", "auth"})   # states that stop all calls until retry()


class AghError(Exception):
    def __init__(self, kind: State, detail: str) -> None:
        super().__init__(f"{kind}: {detail}")
        self.kind, self.detail = kind, detail


# name, method, path, query, body -> (HTTP status, body bytes). Raises AghError for no-creds/unreachable.
Transport = Callable[[str, str, str, dict[str, Any] | None, Any], tuple[int, bytes]]


# -- transport ------------------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib copies request headers onto a redirect, Authorization included. AdGuard's API never
    redirects, so refuse instead of sending the password somewhere else."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"refused redirect to {urlsplit(newurl).netloc}", headers, fp)


def parse_keychain_account(attrs: str) -> str | None:
    """`security find-generic-password -s X` prints attributes (never the password) such as
    `    "acct"<blob>="me"`. Returns the account name."""
    m = re.search(r'^\s*"acct"<blob>="(.*)"\s*$', attrs, re.M)
    return m.group(1) if m else None


class LiveTransport:
    """Real HTTP to 10.8.0.1, authenticated with an AdGuard *session*, not Basic auth.

    Why: AdGuard stores the password as a bcrypt hash, and Basic auth makes it run bcrypt on every
    request. Measured on this 1-vCPU server: ~58 ms CPU per call with Basic auth, 0.49 ms with the
    session cookie, so polling went from ~1.9% of the CPU to almost nothing. One login per panel
    launch (POST /control/login), the cookie kept in memory only (it's as good as the password until
    it expires), logout on shutdown.

    The password itself isn't kept: the Keychain is read only when a login is needed. A rejected
    *cookie* (session expired) costs nothing and triggers one re-login; a rejected *login* counts
    against AdGuard's lockout, so it is returned as 401 and the guard latches.
    """

    def __init__(self, run: Callable[[str], Any], base_url: str = BASE_URL) -> None:
        self._run = run                      # the command registry's runner (keychain_* commands)
        self._base = base_url                # fixed in production; tests point it at a local stub
        self._session: str | None = None     # "agh_session=<token>"
        self.logins = 0                      # for tests and the evidence log
        # ProxyHandler({}): ignore the macOS system proxy and *_proxy env vars. Otherwise a proxy
        # configured for browsing would see the password and the session cookie.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def forget(self) -> None:
        """Drop the session: the next call logs in again, reading the (maybe fixed) Keychain item."""
        self._session = None

    def _credentials(self) -> tuple[str, str]:
        attrs = self._run("keychain_agh_account")
        if not attrs.ok:
            raise AghError("no-creds", f"no Keychain item '{KEYCHAIN_SERVICE}'")
        user = parse_keychain_account(attrs.stdout)
        pw = self._run("keychain_agh_password")
        if not user or not pw.ok:
            raise AghError("no-creds", f"Keychain item '{KEYCHAIN_SERVICE}' has no account or password")
        return user, (pw.stdout[:-1] if pw.stdout.endswith("\n") else pw.stdout)

    def _http(self, method: str, path: str, query: dict[str, Any] | None, body: Any,
              headers: dict[str, str]) -> tuple[int, bytes, list[str]]:
        url = self._base + path + (f"?{urlencode(query, doseq=True)}" if query else "")
        data = json.dumps(body).encode() if body is not None else None
        h = {"Accept": "application/json", **headers}
        if data is not None:
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        try:
            with self._opener.open(req, timeout=TIMEOUT_S) as r:
                return r.status, r.read(MAX_RESPONSE + 1), r.headers.get_all("Set-Cookie") or []
        except urllib.error.HTTPError as e:
            try:
                return e.code, (e.read(2048) if e.fp else b""), []
            finally:
                e.close()
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise AghError("unreachable", f"{self._base}: {reason}") from None

    def _login(self) -> int:
        """One login attempt. Returns 200, or the status to hand to the guard (401 / 429)."""
        user, pw = self._credentials()
        status, _, cookies = self._http("POST", "/control/login", None, {"name": user, "password": pw}, {})
        del pw
        self.logins += 1
        if status == 200:
            for c in cookies:
                name_value = c.split(";", 1)[0].strip()
                if name_value.startswith("agh_session="):
                    self._session = name_value
                    return 200
            return 502                       # logged in but no session cookie: unexpected answer
        return 429 if status == 429 else 401  # 400 = wrong name/password (counts toward the lockout)

    def __call__(self, name: str, method: str, path: str, query: dict[str, Any] | None, body: Any) -> tuple[int, bytes]:
        fresh = False
        if self._session is None:
            st = self._login()
            if st != 200:
                return st, b""
            fresh = True
        assert self._session is not None
        status, raw, _ = self._http(method, path, query, body, {"Cookie": self._session})
        if status in (401, 403) and not fresh:
            # The session expired or was revoked (logout in the dashboard, AdGuard restart with a
            # cleared sessions.db). Not a failed password attempt: log in once more and retry.
            self._session = None
            st = self._login()
            if st != 200:
                return st, b""
            status, raw, _ = self._http(method, path, query, body, {"Cookie": self._session})
        return status, raw

    def logout(self) -> None:
        """End the session on the server (it would otherwise stay valid until it expires)."""
        if self._session:
            try:
                self._http("GET", "/control/logout", None, None, {"Cookie": self._session})
            except AghError:
                pass
            self._session = None


# -- guard ----------------------------------------------------------------------------------------
class AdGuard:
    def __init__(self, transport: Transport, forget: Callable[[], None] | None = None,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep) -> None:
        self._transport, self._forget, self._clock, self._sleep = transport, forget, clock, sleep
        self._call_lock = threading.Lock()   # one request at a time: at most ONE failed login per retry()
        self.state: State = "unknown"
        self.detail = ""
        self.undo = UndoStore(clock)

    @property
    def blocked(self) -> bool:
        return self.state in LATCHING

    def retry(self) -> None:
        """The user fixed the Keychain item (or just wants to try again): re-read it on the next call."""
        with self._call_lock:
            if self._forget:
                self._forget()
            self.state, self.detail = "unknown", ""

    def call(self, name: str, query: dict[str, Any] | None = None, body: Any = None) -> Any:
        method, path = ENDPOINTS[name]       # KeyError = programming error, never user input
        with self._call_lock:
            if self.blocked:
                raise AghError(self.state, self.detail)
            try:
                status, raw = self._transport(name, method, path, query, body)
            except AghError as e:
                self.state, self.detail = e.kind, e.detail
                raise
            if status in (401, 403, 429):
                # Latch: wrong password, or already locked out. Never retry by ourselves.
                why = {401: "AdGuard Home rejected the login from the Keychain",
                       403: "AdGuard Home refused the login (locked out after failed attempts?)",
                       429: "AdGuard Home is rate-limiting logins from this Mac"}[status]
                self.state, self.detail = "auth", f"{why} (HTTP {status})"
                raise AghError("auth", self.detail)
            if not 200 <= status < 300 or len(raw) > MAX_RESPONSE:
                text = raw[:200].decode(errors="replace").strip()
                self.state, self.detail = "error", f"{name}: HTTP {status} {text}"
                raise AghError("error", self.detail)
            self.state, self.detail = "ok", ""
        if not raw.strip():
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            # Some write endpoints answer "OK" as plain text.
            return None

    # -- writes (safe tier: one click, with an undo) ----------------------------------------------
    def pause(self, minutes: int = 10) -> dict[str, Any]:
        self.call("protection", body={"enabled": False, "duration": minutes * 60_000})
        uid = self.undo.put(Undo("protection", f"pause protection {minutes} min"))
        return {"ok": True, "detail": f"protection paused for {minutes} min", "undo": uid}

    def resume(self) -> dict[str, Any]:
        self.call("protection", body={"enabled": True})
        return {"ok": True, "detail": "protection on"}

    def user_rules(self) -> list[str]:
        d = self.call("filtering")
        rules = (d or {}).get("user_rules") or []
        if not isinstance(rules, list):
            raise AghError("error", "filtering/status: user_rules is not a list")
        return [str(r) for r in rules]

    def set_domain(self, domain: str, action: Literal["block", "unblock"]) -> dict[str, Any]:
        d = normalize_domain(domain)
        before = self.user_rules()
        change = change_rules(before, d, action)
        if not change.added and not change.removed:
            return {"ok": True, "detail": f"{d} already {action}ed by your rules", "rule": change.rule}
        self.call("set_rules", body={"rules": change.new})
        if change.rule not in self.user_rules():    # read back 1: did AdGuard store it?
            raise AghError("error", f"set_rules returned OK but {change.rule} is not in the rules")
        uid = self.undo.put(Undo("rules", f"{action} {d}", change))
        took = self._await_engine(d, lambda texts: change.rule in texts)   # read back 2: is DNS using it?
        return {"ok": True, "rule": change.rule, "undo": uid, "active_s": took,
                "detail": f"{action}ed {d}" + (f" · active in DNS after {took:.1f} s" if took is not None
                                                else f" · saved, but DNS didn't use it within {APPLY_TIMEOUT_S:.0f} s")}

    def engine_rules(self, domain: str) -> list[str]:
        """Rule texts the running engine applies to `domain` (check_host)."""
        d = self.call("check_host", query={"name": domain}) or {}
        return [str(r.get("text")) for r in d.get("rules") or [] if isinstance(r, dict)]

    def _await_engine(self, domain: str, done: Callable[[list[str]], bool]) -> float | None:
        """Poll check_host until `done(matching rule texts)`; seconds it took, or None on timeout."""
        t0 = self._clock()
        while True:
            if done(self.engine_rules(domain)):
                return round(self._clock() - t0, 1)
            if self._clock() - t0 >= APPLY_TIMEOUT_S:
                return None
            self._sleep(0.25)

    def apply_undo(self, uid: str) -> dict[str, Any]:
        u = self.undo.pop(uid)
        if u is None:
            return {"ok": False, "detail": "nothing to undo (expired after 10 min, or already undone)"}
        if u.kind == "protection":
            self.resume()
            return {"ok": True, "detail": f"undid: {u.label}"}
        assert u.change is not None
        self.call("set_rules", body={"rules": undo_rules(self.user_rules(), u.change)})
        domain = u.change.rule.removeprefix("@@").removeprefix("||").split("^", 1)[0]
        took = self._await_engine(domain, lambda texts: not set(u.change.added) & set(texts))
        return {"ok": True, "active_s": took, "detail": f"undid: {u.label}" + (f" · active in DNS after {took:.1f} s" if took is not None
                                                                     else f" · saved, but DNS didn't follow within {APPLY_TIMEOUT_S:.0f} s")}


# -- block / unblock rules --------------------------------------------------------------------------
# A hostname in its ASCII (punycode) form. Strict on purpose: the domain becomes part of a filter
# rule, and AdGuard rule syntax has modifiers (`$dnsrewrite=...`, `$client=...`). Anything outside
# [a-z0-9_-] and dots, like `^`, `$`, `|`, `/`, spaces or newlines, could change what the rule does.
DOMAIN_RE = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")


def normalize_domain(raw: str) -> str:
    d = raw.strip().lower().rstrip(".")
    if not d.isascii():
        try:
            d = d.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError(f"not a valid domain name: {raw!r}") from None
    if not DOMAIN_RE.fullmatch(d):
        raise ValueError(f"not a valid domain name: {raw!r}")
    return d


def block_rule(domain: str) -> str:
    """Same text as the dashboard's Block (client_v2/src/stores/filtering.ts). `||d^` matches the
    domain and all its subdomains; `$important` lets it win over allowlist (`@@`) rules in lists."""
    return f"||{domain}^$important"


def allow_rule(domain: str) -> str:
    """The dashboard's Unblock: an exception rule, also `$important`, so it beats an `$important`
    block from a filter list."""
    return f"@@{block_rule(domain)}"


@dataclass(frozen=True)
class RuleChange:
    rule: str                     # the rule this action is about
    new: list[str]                # the full user_rules list to send
    added: tuple[str, ...]
    removed: tuple[str, ...]


def change_rules(rules: list[str], domain: str, action: Literal["block", "unblock"]) -> RuleChange:
    """Like the dashboard: add the wanted rule, drop its opposite; no-op if already there."""
    want, opposite = (block_rule(domain), allow_rule(domain)) if action == "block" else (allow_rule(domain), block_rule(domain))
    if want in rules:
        return RuleChange(want, list(rules), (), ())
    removed = tuple(r for r in rules if r == opposite)
    new = [r for r in rules if r != opposite] + [want]
    return RuleChange(want, new, (want,), removed[:1])


def undo_rules(current: list[str], change: RuleChange) -> list[str]:
    """Reverse only this change against the rules as they are *now*: drop what it added, put back
    what it removed. Rules added since (by me in the dashboard, or another panel action) survive."""
    out = list(current)
    for r in change.added:
        if r in out:
            out.remove(r)
    for r in change.removed:
        if r not in out:
            out.append(r)
    return out


@dataclass
class Undo:
    kind: Literal["protection", "rules"]
    label: str
    change: RuleChange | None = None
    expires: float = 0.0


@dataclass
class UndoStore:
    """Undo tokens live here, in memory, keyed by a random id. The browser only ever holds the id:
    an undo can't be used to send arbitrary rules, and it's gone after a panel restart."""
    clock: Callable[[], float]
    ttl_s: float = 600.0
    _items: dict[str, Undo] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def put(self, u: Undo) -> str:
        uid = secrets.token_urlsafe(12)
        with self._lock:
            now = self.clock()
            self._items = {k: v for k, v in self._items.items() if v.expires > now}
            u.expires = now + self.ttl_s
            self._items[uid] = u
        return uid

    def pop(self, uid: str) -> Undo | None:
        with self._lock:
            u = self._items.pop(uid, None)
        return u if u and u.expires > self.clock() else None


# -- parsers: AdGuard JSON -> card data ---------------------------------------------------------------
def _num(v: Any, default: float = 0) -> float:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else default


def _iso_epoch(s: Any) -> float | None:
    """AdGuard timestamps are RFC 3339 with nanoseconds ('2026-12-26T09:31:02.123456789Z');
    fromisoformat handles at most microseconds, so trim the fraction."""
    if not isinstance(s, str) or not s:
        return None
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)", s)
    if not m:
        return None
    frac = (m.group(2) or "")[:7]
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    t = datetime.fromisoformat(m.group(1) + frac + tz).timestamp()
    return t if t > 0 else None          # Go's zero time (0001-01-01) = "never"


def parse_status(d: Any, fetched_at: float) -> dict[str, Any]:
    if not isinstance(d, dict) or "protection_enabled" not in d:
        raise AghError("error", "status: unexpected answer")
    paused_ms = int(_num(d.get("protection_disabled_duration")))
    enabled = bool(d.get("protection_enabled"))
    return {
        "version": str(d.get("version") or ""),
        "running": bool(d.get("running")),
        "protection": enabled,
        # While paused, protection_enabled is false and the duration counts down (ms). Store the
        # moment it ends, so the page can count down without asking again.
        "paused_until": fetched_at + paused_ms / 1000 if not enabled and paused_ms > 0 else None,
        "dns": [str(a) for a in d.get("dns_addresses") or []],
        "dns_port": d.get("dns_port"),
        "started": _num(d.get("start_time")) / 1000 or None,
    }


def _top(entries: Any, n: int = 10) -> list[dict[str, Any]]:
    """TopArrayEntry lists are [{"name": count}, ...], already sorted by AdGuard."""
    out: list[dict[str, Any]] = []
    for e in entries if isinstance(entries, list) else []:
        if isinstance(e, dict) and len(e) == 1:
            (k, v), = e.items()
            out.append({"name": str(k), "count": _num(v)})
    return out[:n]


def _upstreams(d: dict[str, Any]) -> list[dict[str, Any]]:
    """Responses per upstream, with that upstream's average time (seconds in the API, ms here)."""
    avg = {e["name"]: e["count"] for e in _top(d.get("top_upstreams_avg_time"), 100)}
    return [{**u, "avg_ms": round(avg[u["name"]] * 1000, 1) if u["name"] in avg else None}
            for u in _top(d.get("top_upstreams_responses"), 5)]


def parse_stats(d: Any) -> dict[str, Any]:
    if not isinstance(d, dict) or "num_dns_queries" not in d:
        raise AghError("error", "stats: unexpected answer")
    q = int(_num(d.get("num_dns_queries")))
    # "Blocked" = what the dashboard shows as "Blocked by filters". Safe browsing / parental are off
    # on my server; counted separately so they can't hide in the headline number.
    blocked = int(_num(d.get("num_blocked_filtering")))
    other = int(_num(d.get("num_replaced_safebrowsing")) + _num(d.get("num_replaced_parental")))
    return {
        "queries": q,
        "blocked": blocked,
        "blocked_other": other,
        "blocked_pct": round(blocked / q * 100, 2) if q else None,
        "avg_ms": round(_num(d.get("avg_processing_time")) * 1000, 1),
        "units": d.get("time_units") or "hours",
        # Oldest first, one point per hour (statistics interval 1 day -> 24 points).
        "hourly": [int(_num(v)) for v in d.get("dns_queries") or []],
        "hourly_blocked": [int(_num(v)) for v in d.get("blocked_filtering") or []],
        "top_blocked": _top(d.get("top_blocked_domains")),
        "top_queried": _top(d.get("top_queried_domains")),
        "top_clients": _top(d.get("top_clients"), 5),
        "upstreams": _upstreams(d),
    }


def parse_filtering(d: Any, now: float) -> dict[str, Any]:
    if not isinstance(d, dict) or "filters" not in d:
        raise AghError("error", "filtering/status: unexpected answer")

    def lists(key: str) -> list[dict[str, Any]]:
        out = []
        for f in d.get(key) or []:
            if not isinstance(f, dict):
                continue
            upd = _iso_epoch(f.get("last_updated"))
            out.append({"id": f.get("id"), "name": str(f.get("name") or f.get("url") or "?"),
                        "enabled": bool(f.get("enabled")), "rules": int(_num(f.get("rules_count"))),
                        "updated": upd, "host": urlsplit(str(f.get("url") or "")).netloc})
        return out
    rules = [str(r) for r in d.get("user_rules") or []]
    interval = int(_num(d.get("interval"), 24))
    blocks = lists("filters")
    enabled = [f for f in blocks if f["enabled"]]
    # Stale = no successful refresh for 2 update intervals (+1 h slack): AdGuard keeps using the old
    # copy, so DNS still works, but new ad/tracker domains aren't blocked.
    stale = [f["name"] for f in enabled if interval and (f["updated"] is None or now - f["updated"] > (2 * interval + 1) * 3600)]
    return {
        "enabled": bool(d.get("enabled")),
        "interval_h": interval,
        "lists": blocks,
        "allowlists": lists("whitelist_filters"),
        "rules_total": sum(f["rules"] for f in enabled),
        "stale": stale,
        "user_rules": [r for r in rules if r.strip() and not r.lstrip().startswith(("!", "#"))],
    }


def parse_version(d: Any) -> dict[str, Any]:
    if not isinstance(d, dict):
        raise AghError("error", "version.json: unexpected answer")
    if d.get("disabled"):
        return {"checked": False, "new_version": None, "can_autoupdate": False, "url": None}
    return {"checked": True, "new_version": d.get("new_version") or None,
            "can_autoupdate": bool(d.get("can_autoupdate")), "url": d.get("announcement_url") or None}


BLOCKED_REASONS = frozenset({"FilteredBlackList", "FilteredSafeBrowsing", "FilteredParental", "FilteredBlockedService"})
REASON_TEXT = {
    "NotFilteredNotFound": "processed", "NotFilteredWhiteList": "allowed by rule", "NotFilteredError": "error",
    "FilteredBlackList": "blocked", "FilteredSafeBrowsing": "blocked (safe browsing)", "FilteredParental": "blocked (parental)",
    "FilteredInvalid": "invalid", "FilteredSafeSearch": "safe search", "FilteredBlockedService": "blocked service",
    "Rewrite": "rewritten", "RewriteEtcHosts": "rewritten (hosts)", "RewriteRule": "rewritten (rule)",
}


def parse_querylog(d: Any, list_names: dict[int, str] | None = None) -> dict[str, Any]:
    if not isinstance(d, dict) or not isinstance(d.get("data"), list):
        raise AghError("error", "querylog: unexpected answer")
    names = list_names or {}
    rows = []
    for e in d["data"]:
        if not isinstance(e, dict):
            continue
        q = e.get("question") or {}
        reason = str(e.get("reason") or "")
        rules = [r for r in e.get("rules") or [] if isinstance(r, dict)]
        rule = rules[0] if rules else {}
        lid = rule.get("filter_list_id")
        answers = [a for a in e.get("answer") or [] if isinstance(a, dict)]
        rows.append({
            "t": _iso_epoch(e.get("time")),
            "domain": str(q.get("name") or "").rstrip("."),
            "unicode": q.get("unicode_name") or None,
            "type": str(q.get("type") or ""),
            "client": str(e.get("client") or ""),
            "status": str(e.get("status") or ""),
            "reason": reason,
            "reason_text": REASON_TEXT.get(reason, reason or "?"),
            "blocked": reason in BLOCKED_REASONS,
            "allowed": reason == "NotFilteredWhiteList",
            "rule": rule.get("text") or None,
            # list id 0 = my custom rules in AdGuard Home
            "list": ("custom rules" if lid == 0 else names.get(lid, f"list {lid}")) if lid is not None else None,
            "ms": round(float(e.get("elapsedMs") or 0), 1),
            "cached": bool(e.get("cached")),
            "upstream": str(e.get("upstream") or "") or None,
            "answer": [f"{a.get('type', '')} {a.get('value', '')}".strip() for a in answers][:4],
        })
    # "oldest" is the oldest entry in *this page* (AdGuard's cursor for older_than paging), not the
    # start of the retention period.
    return {"oldest": _iso_epoch(d.get("oldest")), "rows": rows}


SEARCH_RE = re.compile(r"[A-Za-z0-9._:-]{0,64}")


def querylog_query(search: str, blocked_only: bool, limit: int) -> dict[str, Any]:
    """Validated query parameters. AdGuard matches `search` against domain names and client IPs;
    nothing here reaches a shell, but strict input keeps the request predictable anyway."""
    if not SEARCH_RE.fullmatch(search):
        raise ValueError("search: letters, digits, '.', '-', '_', ':' only, at most 64")
    q: dict[str, Any] = {"limit": max(1, min(200, limit)), "offset": 0}
    if search:
        q["search"] = search
    if blocked_only:
        q["reason"] = sorted(BLOCKED_REASONS)   # repeated ?reason=…&reason=… (v1.0 removed response_status)
    return q
