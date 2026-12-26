"""HTTP layer: security gate on every request, static files, the SSE stream, and named actions.

Standard library only (ThreadingHTTPServer): one thread per connection is fine for one user with a
tab or two, and it keeps every security decision visible in this one file.
"""

from __future__ import annotations

import html
import json
import queue
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from . import adguard, audit, config, security
from .glance import glance
from .hub import Hub
from .jobs import JobError, JobRunner
from .sources import DemoSource, Source

Params = dict[str, Any]
Action = Callable[[Params], dict[str, Any]]

MAX_BODY = 64 * 1024
JOB_STREAM = re.compile(r"/api/job/([0-9a-f]{12})/stream")
STATIC_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
                ".json": "application/json", ".woff2": "font/woff2"}

UNAUTHORIZED_PAGE = """<!DOCTYPE html><meta charset="utf-8"><title>vpnpanel</title>
<body style="font:15px ui-monospace,monospace;background:#0b0c0e;color:#e6e8eb;padding:48px">
<h1 style="font-size:18px">Not signed in to this panel launch</h1>
<p>The panel uses a new random token every time it starts. Open it with
<code style="color:#4fd8e0">./panel/run.sh</code>, which signs this browser in.</p></body>"""


class PanelServer(ThreadingHTTPServer):
    daemon_threads = True            # SSE threads must not keep the process alive on Ctrl-C
    allow_reuse_address = True

    def __init__(self, port: int, token: str, hub: Hub, source: Source, jobs: JobRunner | None = None) -> None:
        self.port, self.token, self.hub, self.source = port, token, hub, source
        self.jobs = jobs or JobRunner(source, hub)
        hub.sections.setdefault("jobs", self.jobs.snapshot)
        self.actions: dict[str, Action] = self._build_actions()
        super().__init__((config.HOST, port), Handler)
        self.port = self.server_address[1]          # the real port when 0 was asked for (tests)

    def _build_actions(self) -> dict[str, Action]:
        """Named actions: 'read' (refresh) and 'safe' (connect, AdGuard pause/block with undo). Risky
        ones (confirmation, systemd-run units, streamed log) are jobs: /api/job/*, see jobs.py.
        Each takes the request's JSON object; any parameter it reads is validated right here."""
        def tunnel_connect(_: Params) -> dict[str, Any]:
            r = self.source.run("tunnel_start")
            return {"ok": r.ok, "detail": r.stderr.strip()[:200] if not r.ok else "connecting"}

        def refresh_server(_: Params) -> dict[str, Any]:
            # Read tier: re-runs the agent's status + slow lists now. No prompt, nothing changes.
            self.hub.request_refresh()
            self.hub.request_agh_refresh()
            self.hub.request_hc_refresh()
            return {"ok": True, "detail": "refreshing server checks"}

        def hc_retry(_: Params) -> dict[str, Any]:
            # Read tier: re-read the Keychain item and fetch once. One attempt per click.
            self.source.healthchecks.retry()
            self.hub.request_hc_refresh()
            return {"ok": True, "detail": "Healthchecks: trying the Keychain key again"}

        agh = self.source.adguard

        def agh_pause(_: Params) -> dict[str, Any]:
            r = agh.pause(10)                      # fixed: the only pause the panel offers is 10 min
            self.hub.request_agh_refresh({"status"})
            return r

        def agh_resume(_: Params) -> dict[str, Any]:
            r = agh.resume()
            self.hub.request_agh_refresh({"status"})
            return r

        def agh_domain(action: str) -> Action:
            def run(p: Params) -> dict[str, Any]:
                r = agh.set_domain(_str(p, "domain", 260), action)   # normalize_domain() validates
                self.hub.request_agh_refresh({"filtering", "stats"})
                return r
            return run

        def agh_undo(p: Params) -> dict[str, Any]:
            r = agh.apply_undo(_str(p, "id", 40))
            self.hub.request_agh_refresh({"status", "filtering"})
            return r

        def agh_retry(_: Params) -> dict[str, Any]:
            # Read tier: re-read the Keychain and try once. One attempt per click, never a loop.
            agh.retry()
            self.hub.request_agh_refresh()
            return {"ok": True, "detail": "AdGuard: trying the Keychain login again"}

        actions: dict[str, Action] = {
            "tunnel-connect": tunnel_connect, "refresh-server": refresh_server,
            "agh-pause": agh_pause, "agh-resume": agh_resume, "agh-undo": agh_undo, "agh-retry": agh_retry,
            "agh-block": agh_domain("block"), "agh-unblock": agh_domain("unblock"),
            "hc-retry": hc_retry,
        }
        if isinstance(self.source, DemoSource):
            src = self.source

            def demo_tunnel_down(_: Params) -> dict[str, Any]:
                src.tunnel_up = False
                return {"ok": True, "detail": "demo: tunnel down"}

            def demo_warnings(_: Params) -> dict[str, Any]:
                src.toggle_warnings()
                self.hub.request_refresh()
                self.hub.request_agh_refresh({"version"})
                return {"ok": True, "detail": f"demo: warnings {'on' if src.warnings else 'off'}"}
            actions["demo-tunnel-down"] = demo_tunnel_down
            actions["demo-warnings"] = demo_warnings
        return actions


class Handler(BaseHTTPRequestHandler):
    server: PanelServer
    server_version = "vpnpanel"
    sys_version = ""                 # don't advertise the Python version

    # -- dispatch -----------------------------------------------------------------------------
    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def _refuse_method(self) -> None:
        # Includes OPTIONS: a CORS preflight never succeeds, so cross-origin JS can't send
        # custom headers or JSON bodies here.
        self._text(HTTPStatus.METHOD_NOT_ALLOWED, "method not allowed")

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _refuse_method

    def _handle(self, method: str) -> None:
        port, token = self.server.port, self.server.token
        url = urlsplit(self.path)
        h = self.headers

        # 1. DNS rebinding: Host must be us, exactly.
        if not security.host_ok(h.get("Host"), port):
            return self._text(HTTPStatus.MISDIRECTED_REQUEST, "unexpected Host header")
        # 2. CSRF, layer 1: refuse anything a browser marks as coming from another site/origin.
        if not security.fetch_site_ok(h.get("Sec-Fetch-Site")):
            return self._text(HTTPStatus.FORBIDDEN, "cross-site request refused")
        if not security.origin_ok(h.get("Origin"), port, required=(method == "POST")):
            return self._text(HTTPStatus.FORBIDDEN, "bad or missing Origin")

        # 3. Sign-in: run.sh opens /?t=<token> once; swap it for a SameSite=Strict cookie.
        if method == "GET" and url.path == "/" and "t" in parse_qs(url.query):
            if security.token_eq(parse_qs(url.query)["t"][0], token):
                self.send_response(HTTPStatus.SEE_OTHER)
                self.send_header("Set-Cookie", security.set_cookie_header(token, port))
                self.send_header("Location", "/")
                self._common_headers()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self._html(HTTPStatus.UNAUTHORIZED, UNAUTHORIZED_PAGE)

        # 4. Every other request needs the cookie.
        if not security.token_eq(security.cookie_token(h.get("Cookie"), port), token):
            if method == "GET" and url.path == "/":
                return self._html(HTTPStatus.UNAUTHORIZED, UNAUTHORIZED_PAGE)
            return self._text(HTTPStatus.UNAUTHORIZED, "not signed in")

        # 5. CSRF, layer 2: state changes also need the header only our own JS can set.
        params: Params = {}
        if method == "POST":
            if not security.token_eq(h.get("X-Panel-Token"), token):
                return self._text(HTTPStatus.FORBIDDEN, "missing X-Panel-Token")
            if (h.get("Content-Type") or "").split(";")[0].strip() != "application/json":
                return self._text(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "JSON only")
            length = int(h.get("Content-Length") or 0)
            if length > MAX_BODY:
                return self._text(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "too large")
            raw = self.rfile.read(length)
            try:
                params = json.loads(raw or b"{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                return self._text(HTTPStatus.BAD_REQUEST, "body is not JSON")
            if not isinstance(params, dict):
                return self._text(HTTPStatus.BAD_REQUEST, "body must be a JSON object")

        # -- routes (all authenticated from here on) -------------------------------------------
        if method == "GET" and url.path == "/":
            return self._index()
        if method == "GET" and url.path.startswith("/static/"):
            return self._static(url.path[len("/static/"):])
        if method == "GET" and url.path == "/api/state":
            return self._json(HTTPStatus.OK, self.server.hub.snapshot())
        if method == "GET" and url.path == "/api/stream":
            return self._stream()
        if method == "GET" and url.path == "/api/glance":
            # The menu-bar app's poll. Asking is what keeps the background pace alive (a lease).
            resumed = self.server.hub.touch_background()
            return self._json(HTTPStatus.OK, glance(self.server.hub.snapshot(), resumed))
        if method == "GET" and url.path == "/api/adguard/querylog":
            return self._querylog(parse_qs(url.query))
        if method == "POST" and url.path.startswith("/api/action/"):
            return self._action(url.path[len("/api/action/"):], params)
        if method == "POST" and url.path == "/api/job/plan":
            return self._job_plan(params)
        if method == "POST" and url.path == "/api/job/start":
            return self._job_start(params)
        if method == "GET" and (m := JOB_STREAM.fullmatch(url.path)):
            return self._job_stream(m.group(1))
        return self._text(HTTPStatus.NOT_FOUND, "not found")

    # -- handlers -----------------------------------------------------------------------------
    def _index(self) -> None:
        page = (config.STATIC_DIR / "index.html").read_text()
        # The token goes into the page so our JS can send X-Panel-Token. Only served to a request
        # that already has the cookie, and the CSP + no-CORS keep other origins from reading it.
        page = page.replace("{{TOKEN}}", html.escape(self.server.token, quote=True))
        self._html(HTTPStatus.OK, page)

    def _static(self, rel: str) -> None:
        root = config.STATIC_DIR.resolve()
        path = (root / rel).resolve()
        # Path traversal guard: /static/../../.ssh/... must not escape static/.
        if not path.is_relative_to(root) or not path.is_file() or path.suffix not in STATIC_TYPES:
            return self._text(HTTPStatus.NOT_FOUND, "not found")
        body = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", STATIC_TYPES[path.suffix])
        self.send_header("Content-Length", str(len(body)))
        self._common_headers()
        self.end_headers()
        self.wfile.write(body)

    def _stream(self) -> None:
        """Server-Sent Events: one long response, one `event: state` per hub tick.
        Why SSE and not WebSockets: data flows one way (server -> page), it's plain HTTP (same
        security gate as everything else), and EventSource reconnects by itself."""
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self._common_headers()
        self.end_headers()
        q = self.server.hub.subscribe()
        try:
            self.wfile.write(b"retry: 3000\n\n")
            while True:
                try:
                    msg = q.get(timeout=15)
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")     # comment line: detects dead clients
                    self.wfile.flush()
                    continue
                self.wfile.write(b"event: state\ndata: " + msg.encode() + b"\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        finally:
            self.server.hub.unsubscribe(q)

    def _querylog(self, qs: dict[str, list[str]]) -> None:
        """Read tier, on demand (the page asks while the log is on screen): newest entries, optional
        search and blocked-only filter. Goes through the same AdGuard guard as everything else."""
        one = lambda k, d="": (qs.get(k) or [d])[0]
        try:
            query = adguard.querylog_query(one("search"), one("blocked") == "1", int(one("limit", "50") or 50))
        except ValueError as e:
            return self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "detail": str(e)})
        try:
            data = adguard.parse_querylog(self.server.source.adguard.call("querylog", query=query), self.server.hub.list_names())
        except adguard.AghError as e:
            return self._json(HTTPStatus.BAD_GATEWAY, {"ok": False, "kind": e.kind, "detail": e.detail})
        self._json(HTTPStatus.OK, {"ok": True, **data})

    def _action(self, name: str, params: Params) -> None:
        fn = self.server.actions.get(name)
        if fn is None:
            return self._text(HTTPStatus.NOT_FOUND, "unknown action")
        # The audit line names the action and, for block/unblock, the domain (validated by then, or
        # the action fails): useful later, and never a secret.
        label = name
        try:
            result = fn(params)
            if name in ("agh-block", "agh-unblock"):
                label = f"{name} {adguard.normalize_domain(str(params['domain']))}"
        except ValueError as e:
            result, status = {"ok": False, "detail": str(e)}, HTTPStatus.BAD_REQUEST
        except adguard.AghError as e:
            result, status = {"ok": False, "kind": e.kind, "detail": e.detail}, HTTPStatus.BAD_GATEWAY
        else:
            status = HTTPStatus.OK if result.get("ok") else HTTPStatus.BAD_GATEWAY
        # Which UI asked: the menu-bar app says so in a header. Only the exact value is used, so the
        # header can't put arbitrary text into the audit log.
        if self.headers.get("X-Panel-Client") == "menubar":
            label += " (menu bar)"
        audit.record(label, "ok" if result.get("ok") else f"failed: {result.get('detail', '')[:160]}", self.server.source.mode)
        self._json(status, result)

    # -- jobs -----------------------------------------------------------------------
    def _job_plan(self, params: Params) -> None:
        """Returns what the job would do, under a single-use id; nothing runs yet."""
        try:
            plan = self.server.jobs.plan(_str(params, "kind", 40))
        except ValueError as e:
            return self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "detail": str(e)})
        except JobError as e:
            return self._json(HTTPStatus.CONFLICT, {"ok": False, "detail": str(e)})
        self._json(HTTPStatus.OK, {"ok": True, "plan": plan.public()})

    def _job_start(self, params: Params) -> None:
        try:
            job = self.server.jobs.start(_str(params, "plan", 40))
        except ValueError as e:
            return self._json(HTTPStatus.BAD_REQUEST, {"ok": False, "detail": str(e)})
        except JobError as e:
            return self._json(HTTPStatus.CONFLICT, {"ok": False, "detail": str(e)})
        self._json(HTTPStatus.OK, {"ok": True, "job": job.summary()})

    def _job_stream(self, job_id: str) -> None:
        """SSE for one job: `line` events (with `id:` = line number) and `job` events (steps/state),
        then `end`. A reconnecting EventSource sends Last-Event-ID, so it resumes after the last
        line it got instead of replaying or losing lines: the log survives a page reload, too."""
        job = self.server.jobs.get(job_id)
        if job is None:
            return self._text(HTTPStatus.NOT_FOUND, "no such job")
        try:
            after = int(self.headers.get("Last-Event-ID") or 0)
        except ValueError:
            after = 0
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self._common_headers()
        self.end_headers()
        version = -1
        try:
            self.wfile.write(b"retry: 2000\n\n")
            while True:
                lines, v, done = job.wait(after, version, timeout=15)
                if not lines and v == version and not done:
                    self.wfile.write(b": keepalive\n\n")
                for l in lines:
                    self.wfile.write(f"id: {l['seq']}\nevent: line\ndata: {json.dumps(l)}\n\n".encode())
                    after = l["seq"]
                if v != version or done:
                    self.wfile.write(f"event: job\ndata: {json.dumps(job.summary())}\n\n".encode())
                    version = v
                if done and not job.wait(after, version, timeout=0)[0]:
                    self.wfile.write(b"event: end\ndata: {}\n\n")
                    self.wfile.flush()
                    return
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    # -- responses ----------------------------------------------------------------------------
    def _common_headers(self) -> None:
        for k, v in security.SECURITY_HEADERS.items():
            self.send_header(k, v)

    def _send(self, status: int, ctype: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self._common_headers()
        self.end_headers()
        self.wfile.write(body)

    def _text(self, status: int, msg: str) -> None:
        self._send(status, "text/plain; charset=utf-8", (msg + "\n").encode())

    def _html(self, status: int, page: str) -> None:
        self._send(status, "text/html; charset=utf-8", page.encode())

    def _json(self, status: int, obj: Any) -> None:
        self._send(status, "application/json", json.dumps(obj).encode())

    # -- logging: never print the sign-in URL (it contains the token) ---------------------------
    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        c = int(code) if str(code).isdigit() else 0
        if c >= 400 or self.command == "POST":
            print(f"[http] {self.command} {urlsplit(self.path).path} -> {code}")

    def log_message(self, format: str, *args: Any) -> None:
        pass



def _str(p: Params, key: str, max_len: int) -> str:
    v = p.get(key)
    if not isinstance(v, str) or not v or len(v) > max_len:
        raise ValueError(f"'{key}' must be a non-empty string of at most {max_len} characters")
    return v
