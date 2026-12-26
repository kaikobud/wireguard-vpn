"""Append-only local audit log: when, what, result. Never secrets, never command output."""

from __future__ import annotations

import os
import threading
from datetime import datetime, timezone

from . import config

AUDIT_LOG = config.PANEL_DIR / "audit.log"
_lock = threading.Lock()


def record(action: str, result: str, mode: str) -> None:
    line = f"{datetime.now(timezone.utc).isoformat(timespec='seconds')}\t{mode}\t{action}\t{result}\n"
    with _lock:
        # O_CREAT with 0o600: the file is private from the moment it exists (no chmod race).
        fd = os.open(AUDIT_LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode())
        finally:
            os.close(fd)
