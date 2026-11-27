"""MCP activity log shared by the server and the GUI console.

The MCP server runs in its own process: stdio when a client spawns it, HTTP when
the GUI starts it.  Every lifecycle step and tool call emits one line on stderr,
which keeps stdout pure JSON-RPC; the GUI starts the HTTP service with stderr
redirected to ``analysis/mcp_server.log`` and tails that file into the MCP
console.  Line format and level mapping live here so both sides stay in sync.
"""
from __future__ import annotations

import json
import sys
import time
from typing import Any

PREFIX = "[mcp] "


def emit(message: str) -> None:
    """Write one activity line to stderr; stdout belongs to JSON-RPC."""
    print(PREFIX + message, file=sys.stderr, flush=True)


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
