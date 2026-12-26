"""Request checks for a localhost admin app. Pure functions, so each one has its own unit test.

Threat model: binding to 127.0.0.1 stops the *network*, but not the browser. Any website I visit
runs JavaScript on my Mac and can send requests to http://127.0.0.1:<port>. Two classic attacks:

1. **CSRF** (cross-site request forgery): evil.example makes my browser send
   `POST http://127.0.0.1:8765/api/action/...`. The browser attaches cookies for 127.0.0.1, so a
   cookie-only check would let it through. Defences, layered:
   - the session cookie is `SameSite=Strict`: the browser doesn't attach it to cross-site requests;
   - every POST must also carry `X-Panel-Token`. A cross-origin page can only set a custom header
     after a CORS preflight, and this server never answers preflights with CORS headers;
   - `Origin` (and `Sec-Fetch-Site`) must say the request came from this very origin.
2. **DNS rebinding**: evil.example's DNS first points at their server, then at 127.0.0.1. Now the
   page's JavaScript talks to my panel *as same-origin from its point of view* (origin is still
   evil.example:8765), so it could read responses. The browser sends `Host: evil.example:8765`,
   though, so an exact Host allowlist stops it.

The token is random per launch: `run.sh` opens `/?t=<token>` once, the server swaps it for the
cookie and redirects to `/`, so it doesn't stay in the address bar.
"""

from __future__ import annotations

import hmac
import re
import secrets
from http.cookies import CookieError, SimpleCookie


def new_token() -> str:
    return secrets.token_urlsafe(32)        # 256 bits


TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43,128}")      # token_urlsafe(32) is 43 chars


def read_managed_token(line: str) -> str:
    """The menu-bar app hands over its token on stdin (see __main__ --managed). Refuse anything
    that isn't a long URL-safe string, so a broken parent can't start a panel with a weak token."""
    tok = line.strip()
    if not TOKEN_RE.fullmatch(tok):
        raise ValueError("token on stdin must be 43-128 URL-safe characters")
    return tok


def allowed_hosts(port: int) -> frozenset[str]:
    return frozenset({f"127.0.0.1:{port}", f"localhost:{port}"})


def allowed_origins(port: int) -> frozenset[str]:
    return frozenset({f"http://127.0.0.1:{port}", f"http://localhost:{port}"})


def host_ok(host: str | None, port: int) -> bool:
    """DNS-rebinding defence: the Host header must name this server exactly (port included)."""
    return host is not None and host.lower() in allowed_hosts(port)


def origin_ok(origin: str | None, port: int, *, required: bool) -> bool:
    """Browsers send Origin on every POST and on cross-origin requests. If present it must be ours;
    for state-changing requests it must be present."""
    if origin is None:
        return not required
    return origin in allowed_origins(port)


def fetch_site_ok(sec_fetch_site: str | None) -> bool:
    """Fetch Metadata: `same-origin` (our own JS) or `none` (typed URL, bookmark, run.sh's open).
    Note `same-site` is NOT ok: sites ignore ports, so http://localhost:3000 (any local dev server)
    counts as same-site with us. Absent header (old browser, curl) is allowed; the token still applies."""
    return sec_fetch_site in (None, "same-origin", "none")


def token_eq(given: str | None, token: str) -> bool:
    """Constant-time compare, so response timing doesn't leak how many characters matched."""
    return given is not None and hmac.compare_digest(given.encode(), token.encode())


def cookie_name(port: int) -> str:
    # Cookies ignore ports: another app on 127.0.0.1:XXXX would see a cookie named just "token".
    return f"vpnpanel_{port}"


def cookie_token(cookie_header: str | None, port: int) -> str | None:
    if not cookie_header:
        return None
    try:
        c = SimpleCookie(cookie_header)
    except CookieError:
        return None
    m = c.get(cookie_name(port))
    return m.value if m else None


def set_cookie_header(token: str, port: int) -> str:
    # HttpOnly: page JS can't read it. SameSite=Strict: not sent on cross-site requests.
    # No Max-Age: a session cookie, gone when the browser quits; it's useless after a relaunch anyway.
    return f"{cookie_name(port)}={token}; Path=/; HttpOnly; SameSite=Strict"


SECURITY_HEADERS: dict[str, str] = {
    # Only our own files may run or load; no inline script, no framing (clickjacking), no plugins.
    "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; "
                                "frame-ancestors 'none'"),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",   # other sites can't even embed our JS/CSS/JSON
}
