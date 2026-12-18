"""Terminal debugging client for the Badger MCP tool surface.

This module is imported by ``main.py --cli`` and by ``mcp_server.py --cli``.
It deliberately does not import Qt/PySide6: it must run on a headless Linux
server where the GUI cannot start.  Tools go through the same ``Client``
handler used by JSON-RPC, so a CLI result is the result an AI client would
receive.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import tempfile
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from src.app_paths import APP_DIR, RESOURCE_DIR, is_frozen
from src.automation import (
    AutomationSession,
    frida_module_version,
    frida_server_assets,
)
from src.emulator import find_emulator, list_avds
from src.hook_catalog import discover_hooks
from src.mcp_server import TOOLS, VERSION, Client

HELP = """\
命令:
  help                     显示本帮助
  tools [关键字]           列出 MCP 工具，可按名称/说明过滤
  call <工具> [JSON 参数]  调用工具，例如:
                             call system_status
                             call adb_shell {"command":"getprop ro.product.cpu.abilist"}
  doctor                   输出 Python/adb/AVD/Frida/目录诊断
  json on|off              切换缩进 JSON / 单行 JSON
  quit                     退出

连接已运行的 MCP HTTP 服务时加 --url http://127.0.0.1:8765/mcp；
此时所有调用发往该服务，不再创建本地设备会话。
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="badger --cli",
        description="Badger MCP terminal client (no Qt required)",
    )
    parser.add_argument("--adb", default="", help="explicit adb path")
    parser.add_argument("--serial", default="", help="initial device serial")
    parser.add_argument("--emulator", default="", help="explicit emulator executable")
    parser.add_argument(
        "--url",
        default="",
        help="call a running MCP HTTP server instead of a local session, e.g. http://127.0.0.1:8765/mcp",
    )
    parser.add_argument("--tool", default="", help="call one MCP tool and exit")
    parser.add_argument(
        "--args",
        default="{}",
        help="JSON object for --tool, or @file containing one (default {})",
    )
    parser.add_argument("--doctor", action="store_true", help="print diagnostics and exit")
    parser.add_argument("--json", action="store_true", help="compact single-line JSON output")
    parser.add_argument(
        "--list-tools", action="store_true", help="list MCP tool names and exit"
    )
    parser.add_argument("filter", nargs="?", default="", help="optional filter for --list-tools")
    parser.add_argument("--version", action="version", version=f"Badger MCP CLI {VERSION}")
    return parser


def _parse_arguments(raw: str) -> Dict[str, Any]:
    text = str(raw or "").strip() or "{}"
    if text.startswith("@"):
        path = os.path.abspath(os.path.expanduser(text[1:]))
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"工具参数不是合法 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("工具参数必须是 JSON 对象，例如 {\"package\":\"com.example\"}")
    return payload


def _readable(path: str) -> bool:
    try:
        return os.path.exists(path) and os.access(path, os.R_OK)
    except OSError:
        return False


def _writable_dir(path: str) -> bool:
    try:
        os.makedirs(path, exist_ok=True)
        handle, probe = tempfile.mkstemp(prefix=".badger-write-", dir=path)
        os.close(handle)
        os.unlink(probe)
        return True
    except OSError:
        return False


class RemoteClient:
    """Minimal JSON-RPC client for an already-running Badger HTTP server."""

    def __init__(self, url: str):
        text = str(url or "").strip()
        if not text:
            raise ValueError("--url 不能为空")
        if "://" not in text:
            text = "http://" + text
        text = text.rstrip("/")
        if not text.endswith("/mcp"):
            text += "/mcp"
        self.url = text
        self.base = text[: -len("/mcp")]
        self._request_id = 0

    def _post(self, payload: Dict[str, Any], timeout: int = 3600) -> Dict[str, Any]:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            self.url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code}: {body[:2000]}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"无法连接 {self.url}: {exc.reason}") from exc
        if raw.startswith("event:"):
            for line in raw.splitlines():
                if line.startswith("data:"):
                    raw = line[len("data:"):].strip()
                    break
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise RuntimeError(f"服务返回非 JSON: {raw[:500]}") from exc

    def dispatch(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        self._request_id += 1
        response = self._post(
            {
                "jsonrpc": "2.0",
                "id": self._request_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        if response.get("error"):
            raise RuntimeError(str(response["error"].get("message", response["error"])))
        result = response.get("result") or {}
        if result.get("isError"):
            content = result.get("content") or []
            text = str(content[0].get("text", "")) if content else ""
            raise RuntimeError(text or f"{name} 返回错误")
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            return structured
        content = result.get("content") or []
        text = str(content[0].get("text", "")) if content else ""
        try:
            parsed = json.loads(text)
        except ValueError:
            return {"text": text}
        return parsed if isinstance(parsed, dict) else {"result": parsed}

    def health(self) -> Dict[str, Any]:
        request = urllib.request.Request(self.base + "/health", method="GET")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return json.loads(response.read().decode("utf-8", errors="replace"))
        except (urllib.error.URLError, urllib.error.HTTPError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}


def remote_diagnose(url: str, client: RemoteClient) -> Dict[str, Any]:
    health = client.health()
    try:
        status = client.dispatch("system_status", {})
    except Exception as exc:
        status = {"error": str(exc)}
    return {
        "mode": "remote",
        "url": url,
        "health": health,
        "system_status": status,
    }


def diagnose(session: AutomationSession) -> Dict[str, Any]:
    """Collect the facts needed to debug a headless MCP deployment."""
    status = session.status()
    hooks = discover_hooks(session.hook_dir)
    emulator = status.get("emulator_path") or find_emulator(session.emulator_path)
    avds: List[str] = []
    avd_error = ""
    if emulator:
        try:
            avds = list_avds(str(emulator))
        except Exception as exc:
            avd_error = str(exc)
    return {
        "name": "Badger",
        "version": VERSION,
        "mode": "cli",
        "python": sys.version.split()[0],
        "python_executable": sys.executable,
        "platform": platform.platform(),
        "frozen": is_frozen(),
        "cwd": os.getcwd(),
        "app_dir": APP_DIR,
        "resource_dir": RESOURCE_DIR,
        "hook_dir": session.hook_dir,
        "hook_dir_readable": _readable(session.hook_dir),
        "hook_count": len(hooks),
        "analysis_dir": session.analysis_dir,
        "analysis_writable": _writable_dir(session.analysis_dir),
        "frida_version": frida_module_version(),
        "frida_server_assets": frida_server_assets(),
        "emulator_path": emulator or "",
        "avds": avds,
        "avd_error": avd_error,
        "adb_path": status.get("adb_path", ""),
        "adb_version": status.get("adb_version", ""),
        "adb_error": status.get("adb_error", ""),
        "devices": status.get("devices", []),
        "selected_serial": status.get("selected_serial", ""),
        "frida_attached": status.get("frida_attached", False),
        "proxy_active": status.get("proxy_active", False),
        "logcat_running": status.get("logcat_running", False),
    }


def _dump(payload: Any, compact: bool) -> None:
    if compact:
        print(json.dumps(payload, ensure_ascii=False, default=str))
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))


def _tool_names(filter_text: str) -> List[Dict[str, str]]:
    needle = filter_text.strip().lower()
    result = []
    for tool in TOOLS:
        name = str(tool.get("name", ""))
        description = str(tool.get("description", ""))
        if needle and needle not in name.lower() and needle not in description.lower():
            continue
        result.append({"name": name, "description": description})
    return result


def _print_tools(filter_text: str = "") -> None:
    tools = _tool_names(filter_text)
    if not tools:
        print("没有匹配的工具。")
        return
    width = max(len(item["name"]) for item in tools)
    for item in tools:
        print(f"{item['name']:<{width}}  {item['description']}")


def _invoke(client: Any, name: str, arguments: Dict[str, Any], compact: bool) -> bool:
    try:
        result = client.dispatch(name, arguments)
    except Exception as exc:
        _dump({"error": str(exc) or type(exc).__name__, "tool": name}, compact)
        return False
    _dump(result, compact)
    return True


def _repl(client: Any, doctor, compact: bool) -> int:
    interactive = sys.stdin.isatty()
    if interactive:
        print(f"Badger MCP CLI {VERSION} — 输入 help 查看命令，quit 退出。")
    while True:
        try:
            if interactive:
                line = input("badger> ")
            else:
                line = sys.stdin.readline()
                if not line:
                    break
        except (EOFError, KeyboardInterrupt):
            if interactive:
                print()
            break
        line = line.strip()
        if not line:
            continue
        command, _, rest = line.partition(" ")
        command = command.lower()
        rest = rest.strip()
        if command in ("quit", "exit", "q"):
            break
        if command in ("help", "?"):
            print(HELP)
            continue
        if command == "tools":
            _print_tools(rest)
            continue
        if command == "doctor":
            try:
                _dump(doctor(), compact)
            except (OSError, UnicodeError, ValueError) as exc:
                print(f"诊断失败: {exc}")
            continue
        if command == "json":
            value = rest.lower()
            if value in ("on", "1", "true", "pretty"):
                compact = False
                print("JSON 输出: 缩进")
            elif value in ("off", "0", "false", "compact"):
                compact = True
                print("JSON 输出: 单行")
            else:
                print("用法: json on|off")
            continue
        if command == "call":
            name, _, raw = rest.partition(" ")
            name = name.strip()
            if not name:
                print("用法: call <工具> [JSON 参数]")
                continue
            try:
                arguments = _parse_arguments(raw)
            except (OSError, UnicodeError, ValueError) as exc:
                print(f"参数错误: {exc}")
                continue
            _invoke(client, name, arguments, compact)
            continue
        # Allow `badger> system_status` as a shorthand for `call system_status`.
        if command in {str(tool.get("name", "")) for tool in TOOLS}:
            try:
                arguments = _parse_arguments(rest)
            except (OSError, UnicodeError, ValueError) as exc:
                print(f"参数错误: {exc}")
                continue
            _invoke(client, command, arguments, compact)
            continue
        print(f"未知命令: {command}。输入 help 查看命令。")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_tools:
        _print_tools(args.filter)
        return 0
    if args.url:
        try:
            remote = RemoteClient(args.url)
        except ValueError as exc:
            _dump({"error": str(exc)}, args.json)
            return 2
        if args.doctor:
            _dump(remote_diagnose(args.url, remote), args.json)
            return 0
        if args.tool:
            try:
                arguments = _parse_arguments(args.args)
            except (OSError, UnicodeError, ValueError) as exc:
                _dump({"error": str(exc), "tool": args.tool}, args.json)
                return 2
            return 0 if _invoke(remote, args.tool, arguments, args.json) else 1
        return _repl(remote, lambda: remote_diagnose(args.url, remote), args.json)

    session = AutomationSession(
        adb_path=args.adb, serial=args.serial, on_event=lambda event: None
    )
    if args.emulator:
        session.emulator_path = args.emulator
    client = Client(session)
    try:
        if args.doctor:
            _dump(diagnose(session), args.json)
            return 0
        if args.tool:
            try:
                arguments = _parse_arguments(args.args)
            except (OSError, UnicodeError, ValueError) as exc:
                _dump({"error": str(exc), "tool": args.tool}, args.json)
                return 2
            return 0 if _invoke(client, args.tool, arguments, args.json) else 1
        return _repl(client, lambda: diagnose(session), args.json)
    finally:
        session.close()


if __name__ == "__main__":
    raise SystemExit(main())
