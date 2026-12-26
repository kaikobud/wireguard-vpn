"""Entry point: `python3 -E -s -m vpnpanel [--demo] [--port N] [--no-browser]` (run.sh does this)."""

from __future__ import annotations

import argparse
import errno
import signal
import subprocess
import sys

from . import config, security
from .hub import Hub
from .jobs import JobRunner
from .server import PanelServer
from .sources import DemoSource, LiveSource, Source


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vpnpanel", description="Local control panel for your WireGuard VPN server.")
    ap.add_argument("--demo", action="store_true", help="fake data from fixtures: no SSH, no network")
    ap.add_argument("--port", type=int, default=config.DEFAULT_PORT)
    ap.add_argument("--no-browser", action="store_true", help="don't open the browser")
    args = ap.parse_args(argv)

    source: Source = DemoSource() if args.demo else LiveSource()
    token = security.new_token()
    hub = Hub(source)
    jobs = JobRunner(source, hub)
    hub.sections["jobs"] = jobs.snapshot
    try:
        server = PanelServer(args.port, token, hub, source, jobs)
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            print(f"Port {args.port} is in use. Is the panel already running?  lsof -nP -iTCP:{args.port} -sTCP:LISTEN",
                  file=sys.stderr)
            return 1
        raise
    hub.start()

    def on_term(*_: object) -> None:          # `kill` behaves like Ctrl-C: close the SSH master too
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_term)

    base = f"http://{config.HOST}:{args.port}"
    print(f"vpnpanel ({source.mode}) on {base}  (Ctrl-C to stop)")
    print("Signed-in browsers can reopen that URL until the panel restarts; a restart needs run.sh again.")
    if not args.no_browser:
        # The token is in this argv for a moment (visible to `ps` for my own user only), and in the
        # browser history as a one-time URL that is useless after this launch.
        subprocess.run(["/usr/bin/open", f"{base}/?t={token}"], check=False)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        server.server_close()
        source.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
