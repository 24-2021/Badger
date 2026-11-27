"""MCP activity log shared by the server and the GUI log page.

The MCP server runs in its own process: stdio when a client spawns it, HTTP when
the GUI starts it.  Every lifecycle step and tool call is written to
``analysis/mcp.log`` and, for stdio/HTTP troubleshooting, echoed on stderr;
stdout stays pure JSON-RPC because clients parse it.

Writing the file from inside the server is what makes the GUI log page see calls
that a client started by itself: the child process appends to the same file the
GUI tails, no matter who spawned it.  Line format and level mapping live here so
server and GUI stay in sync.
"""
from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

PREFIX = "[mcp] "
LOG_NAME = "mcp.log"
MAX_BYTES = 4 * 1024 * 1024
KEEP_BYTES = 512 * 1024


def log_path() -> str:
    """Activity log location: ``BADGER_MCP_LOG``, else ``<app>/analysis/mcp.log``."""
    configured = os.environ.get("BADGER_MCP_LOG", "").strip()
    if configured:
        return configured
    from src.app_paths import APP_DIR

    return os.path.join(APP_DIR, "analysis", LOG_NAME)


def _rotate(path: str) -> None:
    """Keep the newest ``KEEP_BYTES`` so the file never grows without bound."""
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - KEEP_BYTES))
            tail = handle.read()
        start = tail.find(b"\n")
        tail = tail[start + 1:] if start >= 0 else b""
        with open(path, "wb") as handle:
            handle.write(tail)
    except OSError:
        pass


def _append(line: str) -> None:
    """Append one line; failures must never break the JSON-RPC stream."""
    path = log_path()
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        try:
            too_big = os.path.getsize(path) > MAX_BYTES
        except OSError:
            too_big = False
        if too_big:
            _rotate(path)
        with open(path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
    except OSError:
        pass


def note(message: str) -> None:
    """Record a GUI-side MCP event (start/stop) in the shared activity log."""
    _append(PREFIX + message)


def emit(message: str) -> None:
    """Write one activity line to the log file and stderr; stdout stays JSON-RPC."""
    line = PREFIX + message
    _append(line)
    print(line, file=sys.stderr, flush=True)


def brief(value: Any, limit: int = 120) -> str:
    """Compact single-line rendering of tool arguments."""
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def call_started(name: str, args: Any) -> float:
    """Log the call; the returned timestamp feeds :func:`call_finished`."""
    emit(f"-> {name} {brief(args)}")
    return time.perf_counter()


def call_finished(name: str, started_at: float, payload: Any, is_error: bool = False) -> None:
    elapsed = (time.perf_counter() - started_at) * 1000
    try:
        size = len(json.dumps(payload, ensure_ascii=False, default=str))
    except (TypeError, ValueError):
        size = 0
    emit(f"<- {name} {'error' if is_error else 'ok'} {elapsed:.0f}ms {size}B")


def strip_prefix(line: str) -> str:
    """Console text without the shared prefix; empty for a bare prefix."""
    text = line.strip()
    if text.startswith(PREFIX):
        return text[len(PREFIX):]
    return "" if text == PREFIX.strip() else text


def level_of(line: str) -> str:
    """Map one log line to a ``LogView`` level."""
    lowered = line.lower()
    if (
        "traceback" in lowered
        or "error" in lowered
        or "failed" in lowered
        or "失败" in line
        or "异常" in line
    ):
        return "error"
    if "warn" in lowered or "警告" in line:
        return "warning"
    return "info"
