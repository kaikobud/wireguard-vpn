#!/usr/bin/env bash
# Start the VPN control panel on 127.0.0.1 and open it in the browser.
#   ./panel/run.sh            live: talks to the server over `ssh vpn` (tunnel must be up)
#   ./panel/run.sh --demo     fixtures only: no SSH, no network
#   ./panel/run.sh --test     run the unit tests and exit
#   ./panel/run.sh --parity   run monthly-check.sh and the panel's checks once, diff them, exit
# Extra flags go to the app: --port N, --no-browser.
#
# No venv: the panel uses only the Python standard library (see README.md for why).
# -E ignores PYTHON* environment variables, -s ignores user site-packages: only code in panel/ and
# the standard library is imported.
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || { echo "Python >= 3.11 needed (found: $("$PY" --version 2>&1))" >&2; exit 1; }

if [[ "${1:-}" == "--test" ]]; then
  shift
  exec "$PY" -E -s -m unittest discover -s tests -t . "$@"
fi
if [[ "${1:-}" == "--parity" ]]; then
  exec "$PY" -E -s -u -m vpnpanel.parity
fi
exec "$PY" -E -s -u -m vpnpanel "$@"   # -u: log lines appear immediately, even when piped
