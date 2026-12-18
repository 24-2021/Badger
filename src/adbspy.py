"""ADBSpy: a loopback-only web console for an authorized Android device.

The original 24adbspy project was a Go web app that listened on every
interface, used a fixed port, and had no authentication.  This module keeps
the browser UI and re-implements the backend with two hard rules:

* the HTTP server binds ``127.0.0.1`` on a random port;
* every non-bootstrap request must carry a random per-run token, either as an
  ``HttpOnly`` cookie set by the bootstrap URL or as ``X-Badger-Token``.

It is a local convenience for a device already connected through Badger's adb;
it is not a remote access service.  Only use it on devices you own or have
explicit permission to test.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import posixpath
import re
import secrets
import shlex
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

from .adb import find_adb
from .app_paths import resource_path

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_SERIAL_RE = re.compile(r"^[A-Za-z0-9_.:\-]+$")
_ADDRESS_RE = re.compile(r"^[A-Za-z0-9.\-]+(?::[0-9]+)?$")
_TOKEN_COOKIE = "adbspy_token"
_MAX_JSON = 1024 * 1024
_MAX_EDIT = 2 * 1024 * 1024
_MAX_EDIT_JSON = _MAX_EDIT * 2 + 64 * 1024
_MAX_UPLOAD = 128 * 1024 * 1024
_MAX_DOWNLOAD = 64 * 1024 * 1024
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_PROTECTED_PATHS = {"/", "/system", "/data"}

Runner = Callable[[List[str], float], Tuple[int, str, str]]


class AdbSpyError(RuntimeError):
    """User-actionable ADBSpy failure."""


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _static_dir() -> str:
    return resource_path("adbspy_static")


def _valid_serial(serial: str) -> bool:
    return bool(serial and len(serial) <= 128 and _SERIAL_RE.match(serial))


def remote_path(value: str, protect: bool = True) -> str:
    path = str(value or "").strip()
    if not path.startswith("/") or "\x00" in path:
        raise AdbSpyError("路径必须是 Android 绝对路径")
    path = posixpath.normpath(path)
    # POSIX keeps a leading double slash (``//`` / ``//data``); collapse it so
    # the protected-path check cannot be bypassed with extra slashes.
    if path.startswith("//"):
        path = "/" + path.lstrip("/")
    if protect and path in _PROTECTED_PATHS:
        raise AdbSpyError(f"拒绝操作受保护路径 {path}")
    return path


def parse_devices(output: str) -> List[Dict[str, str]]:
    devices: List[Dict[str, str]] = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        if not _valid_serial(serial):
            continue
        model = ""
        for field in parts[2:]:
            if field.startswith("model:"):
                model = field[len("model:"):].replace("_", " ")
                break
        devices.append({"serial": serial, "state": state, "model": model})
    return devices


def parse_ls(output: str) -> List[Dict[str, Any]]:
    files: List[Dict[str, Any]] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line or line.startswith("total "):
            continue
        fields = line.split()
        if len(fields) < 5 or fields[0][:1] not in ("d", "-", "l"):
            continue
        date_at = -1
        for index in range(3, len(fields) - 1):
            if re.match(r"^\d{4}-\d{2}-\d{2}$", fields[index]) and re.match(
                r"^\d{1,2}:\d{2}$", fields[index + 1]
            ):
                date_at = index
                break
        if date_at < 0:
            continue
        name = " ".join(fields[date_at + 2:])
        if not name:
            continue
        is_dir = fields[0].startswith("d")
        if " -> " in name:
            name, _target = name.split(" -> ", 1)
            is_dir = True
        size = fields[date_at - 1] if date_at > 0 else "?"
        files.append(
            {
                "name": name,
                "permissions": fields[0],
                "size": size,
                "date": fields[date_at],
                "time": fields[date_at + 1],
                "is_dir": is_dir,
            }
        )
    return files


def _parse_contacts(output: str) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    current: Dict[str, str] = {}
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Row:"):
            if current:
                rows.append(current)
            current = {}
            rest = line.split(":", 1)[-1].strip()
            for token in rest.split(", "):
                if "=" in token:
                    key, value = token.split("=", 1)
                    current[key] = value
        elif "=" in line and current:
            for token in line.split(", "):
                if "=" in token:
                    key, value = token.split("=", 1)
                    current[key] = value
    if current:
        rows.append(current)
    return rows


def _parse_sms(output: str) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("Row:"):
            continue
        row: Dict[str, str] = {}
        for token in line.split(" ", 1)[-1].split(", "):
            if "=" in token:
                key, value = token.split("=", 1)
                row[key] = value
        if row:
            rows.append(row)
    return rows


class AdbSpyServer:
    """One ADBSpy HTTP server instance."""

    def __init__(
        self,
        adb_path: str = "",
        host: str = "127.0.0.1",
        port: int = 0,
        static_dir: str = "",
        runner: Optional[Runner] = None,
    ) -> None:
        self.adb_path = adb_path or find_adb()
        self.host = host
        self.requested_port = port
        self.static_dir = static_dir or _static_dir()
        self._runner = runner
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._token = secrets.token_urlsafe(24)
        self.port = 0
        self.url = ""
        self._ws_lock = threading.Lock()
        self._ws_procs: set[subprocess.Popen] = set()

    @property
    def running(self) -> bool:
        return self._httpd is not None

    def start(self) -> str:
        if self._httpd is not None:
            return self.url
        try:
            httpd = _AdbSpyHttpServer(
                (self.host, self.requested_port), _AdbSpyHandler, self
            )
        except OSError as exc:
            raise AdbSpyError(f"ADBSpy 无法绑定 {self.host}: {self.requested_port}: {exc}") from exc
        self._httpd = httpd
        self.port = int(httpd.server_address[1])
        self.url = f"http://127.0.0.1:{self.port}/?token={self._token}"
        self._thread = threading.Thread(
            target=httpd.serve_forever, name="adbspy-http", daemon=True
        )
        self._thread.start()
        return self.url

    def stop(self) -> None:
        with self._ws_lock:
            procs = list(self._ws_procs)
        for proc in procs:
            try:
                proc.terminate()
            except Exception:
                pass
        httpd = self._httpd
        self._httpd = None
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        thread = self._thread
        self._thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)
        self.port = 0
        self.url = ""

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "url": self.url,
            "port": self.port,
            "host": self.host,
            "adb_path": self.adb_path,
            "token_set": bool(self._token),
            "static_dir": self.static_dir,
        }

    # -- request helpers -------------------------------------------------

    def token_ok(self, supplied: str) -> bool:
        if not supplied:
            return False
        # compare_digest(str, str) raises TypeError for non-ASCII input, which
        # can be triggered by percent-decoded query/cookie bytes; compare bytes.
        try:
            left = str(supplied).encode("utf-8")
            right = str(self._token).encode("utf-8")
        except (UnicodeEncodeError, AttributeError):
            return False
        return hmac.compare_digest(left, right)

    def run(self, args: List[str], timeout: float = 60.0) -> Tuple[int, str, str]:
        if self._runner is not None:
            return self._runner(args, timeout)
        cmd = [self.adb_path] + args
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                creationflags=_CREATE_NO_WINDOW,
            )
        except FileNotFoundError as exc:
            raise AdbSpyError(f"找不到 adb: {self.adb_path}") from exc
        except subprocess.TimeoutExpired as exc:
            raise AdbSpyError(f"adb 命令超时（{timeout:.0f}s）") from exc
        return proc.returncode, _decode(proc.stdout), _decode(proc.stderr)

    def binary(self, args: List[str], timeout: float = 120.0, limit: int = _MAX_DOWNLOAD) -> bytes:
        if self._runner is not None:
            code, out, err = self._runner(args, timeout)
            if code != 0:
                raise AdbSpyError(err.strip() or out.strip() or f"adb 退出码 {code}")
            data = out.encode("utf-8", errors="replace")
            if len(data) > limit:
                raise AdbSpyError(_too_large_message(limit))
            return data
        cmd = [self.adb_path] + args
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=_CREATE_NO_WINDOW,
            )
        except FileNotFoundError as exc:
            raise AdbSpyError(f"找不到 adb: {self.adb_path}") from exc
        chunks: List[bytes] = []
        state = {"total": 0, "too_large": False}

        def drain() -> None:
            assert proc.stdout is not None
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                state["total"] += len(chunk)
                if state["total"] > limit:
                    state["too_large"] = True
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    break
                chunks.append(chunk)

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise AdbSpyError(f"adb 命令超时（{timeout:.0f}s）")
        finally:
            pass
        reader.join(timeout=5)
        if state["too_large"]:
            raise AdbSpyError(_too_large_message(limit))
        err_text = ""
        if proc.stderr is not None:
            try:
                err_text = _decode(proc.stderr.read() or b"")
            except OSError:
                err_text = ""
        if proc.returncode != 0:
            raise AdbSpyError(err_text.strip() or f"adb 退出码 {proc.returncode}")
        return b"".join(chunks)

    def read_text(self, serial: str, remote: str) -> str:
        size_out = self.ok_shell(
            serial, f"wc -c < {shlex.quote(remote)}", timeout=30
        ).strip()
        try:
            size = int(size_out.splitlines()[-1])
        except (ValueError, IndexError) as exc:
            raise AdbSpyError("无法读取文件大小") from exc
        if size > _MAX_EDIT:
            raise AdbSpyError("文件超过 2 MiB，无法在编辑器中打开")
        data = self.binary(["-s", serial, "exec-out", "cat", remote])
        if len(data) > _MAX_EDIT:
            raise AdbSpyError("文件超过 2 MiB，无法在编辑器中打开")
        if b"\x00" in data:
            raise AdbSpyError("文件包含 NUL 字节，可能是二进制文件")
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AdbSpyError("文件不是有效的 UTF-8 文本") from exc

    def write_text(
        self, serial: str, remote: str, data: bytes, timeout: float = 180.0
    ) -> None:
        if len(data) > _MAX_EDIT:
            raise AdbSpyError("文件超过 2 MiB，无法保存")
        temp = tempfile.NamedTemporaryFile(delete=False, suffix=".txt")
        try:
            temp.write(data)
            temp.close()
            code, out, err = self.run(
                ["-s", serial, "push", temp.name, remote], timeout
            )
            if code != 0:
                raise AdbSpyError(err.strip() or out.strip() or "保存失败")
        finally:
            try:
                os.unlink(temp.name)
            except OSError:
                pass

    def shell(self, serial: str, command: str, timeout: float = 60.0) -> Tuple[int, str, str]:
        return self.run(["-s", serial, "shell", command], timeout)

    def ok_shell(self, serial: str, command: str, timeout: float = 60.0) -> str:
        code, out, err = self.shell(serial, command, timeout)
        if code != 0:
            raise AdbSpyError(err.strip() or out.strip() or f"adb 退出码 {code}")
        return out

    def open_terminal(self, serial: str) -> subprocess.Popen:
        cmd = [self.adb_path, "-s", serial, "shell", "-t", "-t"]
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                creationflags=_CREATE_NO_WINDOW,
            )
        except FileNotFoundError as exc:
            raise AdbSpyError(f"找不到 adb: {self.adb_path}") from exc
        with self._ws_lock:
            self._ws_procs.add(proc)
        return proc

    def release_terminal(self, proc: subprocess.Popen) -> None:
        with self._ws_lock:
            self._ws_procs.discard(proc)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass


class _AdbSpyHttpServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, app: AdbSpyServer):
        self.app = app
        super().__init__(address, handler)


class _AdbSpyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "BadgerADBSpy/1.0"
    sys_version = ""
    app: AdbSpyServer

    def log_message(self, fmt: str, *args) -> None:
        return

    # -- plumbing --------------------------------------------------------

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return True
        app = self.server.app  # type: ignore[attr-defined]
        allowed = {
            f"127.0.0.1:{app.port}",
            f"localhost:{app.port}",
            f"[::1]:{app.port}",
        }
        if app.port == 80:
            allowed |= {"127.0.0.1", "localhost", "[::1]"}
        return host in allowed

    def _cookie_token(self) -> str:
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            key, sep, value = part.strip().partition("=")
            if sep and key == _TOKEN_COOKIE:
                return value
        return ""

    def _query_token(self) -> str:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        return (query.get("token") or [""])[0]

    def _authorized(self) -> bool:
        app = self.server.app  # type: ignore[attr-defined]
        header = self.headers.get("X-Badger-Token") or ""
        return app.token_ok(header) or app.token_ok(self._cookie_token()) or app.token_ok(
            self._query_token()
        )

    def _set_cookie(self) -> None:
        app = self.server.app  # type: ignore[attr-defined]
        self.send_header(
            "Set-Cookie",
            f"{_TOKEN_COOKIE}={app._token}; HttpOnly; SameSite=Strict; Path=/",
        )

    def _common_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")

    def _send_bytes(
        self,
        data: bytes,
        content_type: str = "application/octet-stream",
        status: int = 200,
        extra: Optional[Dict[str, str]] = None,
        cache: bool = False,
    ) -> None:
        self.send_response(status)
        self._common_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if not cache:
            self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _send_json(self, payload: Any, status: int = 200) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(data, "application/json; charset=utf-8", status)

    def _error(self, message: str, status: int = 400) -> None:
        self._send_json({"error": message, "message": message}, status)

    def _deny_page(self) -> None:
        page = (
            "<!doctype html><meta charset='utf-8'>"
            "<title>ADBSpy</title>"
            "<body style='font:15px system-ui;padding:40px;max-width:640px;margin:auto'>"
            "<h2>ADBSpy 需要 Badger 授权</h2>"
            "<p>请从 Badger 的「ADBSpy」页面点击「启动 ADBSpy」打开此控制台。</p>"
            "<p>该服务只监听 127.0.0.1，并使用每次启动随机生成的访问令牌。</p>"
            "</body>"
        ).encode("utf-8")
        self._send_bytes(page, "text/html; charset=utf-8", 403)

    def _read_body(self, limit: int = _MAX_JSON) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            raise AdbSpyError("无效的 Content-Length")
        if length < 0 or length > limit:
            raise AdbSpyError(f"请求体超过限制（{limit // 1024 // 1024} MB）")
        return self.rfile.read(length) if length else b""

    def _read_json(self, limit: int = _MAX_JSON) -> Dict[str, Any]:
        body = self._read_body(limit)
        try:
            payload = json.loads(body.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AdbSpyError("请求体不是有效 JSON") from exc
        if not isinstance(payload, dict):
            raise AdbSpyError("请求体必须是 JSON 对象")
        return payload

    def _serve_static(self, relative: str) -> None:
        app = self.server.app  # type: ignore[attr-defined]
        base = os.path.realpath(app.static_dir)
        target = os.path.realpath(os.path.join(base, relative.replace("/", os.sep)))
        if target != base and not target.startswith(base + os.sep):
            self._error("拒绝路径", 404)
            return
        if not os.path.isfile(target):
            self._error("文件不存在", 404)
            return
        try:
            with open(target, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            self._error(f"读取静态文件失败: {exc}", 500)
            return
        content_type = mimetypes.guess_type(target)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in (
            "application/javascript",
            "application/json",
            "image/svg+xml",
        ):
            content_type += "; charset=utf-8"
        self._send_bytes(data, content_type, 200, cache=relative != "index.html")

    # -- HTTP verbs ------------------------------------------------------

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        if not self._host_ok():
            self._error("拒绝非 loopback Host", 403)
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        if path == "/favicon.ico":
            self._send_bytes(b"", "image/x-icon", 204)
            return
        if path == "/api/ws/shell":
            self._websocket()
            return
        if path.startswith("/api/"):
            if not self._authorized():
                self._error("未授权：请从 Badger 启动 ADBSpy", 401)
                return
            try:
                self._api_get(path, urllib.parse.parse_qs(parsed.query))
            except AdbSpyError as exc:
                self._error(str(exc), 400)
            except Exception as exc:
                self._error(f"ADBSpy 请求失败: {exc}", 500)
            return

        # The token URL is a one-time bootstrap: exchange it for a cookie and
        # redirect so the token does not stay in the address bar/history.
        query_token = (urllib.parse.parse_qs(parsed.query).get("token") or [""])[0]
        if path in ("/", "/index.html") and query_token:
            app = self.server.app  # type: ignore[attr-defined]
            if not app.token_ok(query_token):
                self._deny_page()
                return
            self.send_response(302)
            self._common_headers()
            self._set_cookie()
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if not self._authorized():
            self._deny_page()
            return
        relative = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
        self._serve_static(relative)

    def do_POST(self) -> None:
        if not self._host_ok():
            self._error("拒绝非 loopback Host", 403)
            return
        if not self._authorized():
            self._error("未授权：请从 Badger 启动 ADBSpy", 401)
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        try:
            self._api_post(path, urllib.parse.parse_qs(parsed.query))
        except AdbSpyError as exc:
            self._error(str(exc), 400)
        except Exception as exc:
            self._error(f"ADBSpy 请求失败: {exc}", 500)

    # -- API -------------------------------------------------------------

    def _api_get(self, path: str, query: Dict[str, List[str]]) -> None:
        app = self.server.app  # type: ignore[attr-defined]
        if path == "/api/devices":
            code, out, err = app.run(["devices", "-l"], timeout=30)
            if code != 0:
                raise AdbSpyError(err.strip() or out.strip() or "adb devices 失败")
            self._send_json(parse_devices(out))
            return
        serial = self._serial(query)
        if path == "/api/files":
            remote = self._query(query, "path") or "/"
            remote = remote_path(remote)
            listing = app.ok_shell(serial, f"ls -l {shlex.quote(remote.rstrip('/') + '/')}", timeout=30)
            self._send_json(parse_ls(listing))
            return
        if path == "/api/download":
            remote = remote_path(self._query(query, "path"))
            data = app.binary(["-s", serial, "exec-out", "cat", remote])
            name = _download_filename(remote)
            self._send_bytes(
                data,
                "application/octet-stream",
                extra={"Content-Disposition": _content_disposition(name)},
            )
            return
        if path == "/api/file":
            remote = remote_path(self._query(query, "path"))
            content = app.read_text(serial, remote)
            self._send_json(
                {
                    "path": remote,
                    "content": content,
                    "size": len(content.encode("utf-8")),
                }
            )
            return
        if path == "/api/view":
            remote = remote_path(self._query(query, "path"))
            data = app.binary(["-s", serial, "exec-out", "cat", remote])
            self._send_bytes(data, _view_type(remote))
            return
        if path == "/api/screenshot":
            data = app.binary(["-s", serial, "exec-out", "screencap", "-p"])
            self._send_bytes(data, "image/png")
            return
        if path.startswith("/api/info/"):
            self._api_info(path.rsplit("/", 1)[-1], serial)
            return
        raise AdbSpyError("未知 API")

    def _api_post(self, path: str, query: Dict[str, List[str]]) -> None:
        app = self.server.app  # type: ignore[attr-defined]
        if path == "/api/connect":
            payload = self._read_json()
            address = str(payload.get("address") or "").strip()
            if not _ADDRESS_RE.match(address):
                raise AdbSpyError("地址格式应为 host 或 host:port")
            code, out, err = app.run(["connect", address], timeout=30)
            text = (out + err).strip()
            if code != 0:
                raise AdbSpyError(text or "adb connect 失败")
            self._send_json({"message": text or "connected"})
            return
        if path == "/api/shell":
            payload = self._read_json()
            serial = self._payload_serial(payload)
            command = str(payload.get("command") or "").strip()
            if not command:
                raise AdbSpyError("命令不能为空")
            code, out, err = app.shell(serial, command)
            result: Dict[str, str] = {"output": out}
            if code != 0 or err.strip():
                result["error"] = err.strip() or out.strip()
            self._send_json(result)
            return
        if path == "/api/file":
            payload = self._read_json(_MAX_EDIT_JSON)
            serial = self._payload_serial(payload)
            remote = remote_path(str(payload.get("path") or ""))
            content = payload.get("content")
            if not isinstance(content, str):
                raise AdbSpyError("content 必须是字符串")
            if "\x00" in content:
                raise AdbSpyError("content 不能包含 NUL 字节")
            data = content.encode("utf-8")
            if len(data) > _MAX_EDIT:
                raise AdbSpyError("文件超过 2 MiB，无法保存")
            app.write_text(serial, remote, data)
            self._send_json({"message": "Saved successfully", "size": len(data)})
            return
        if path == "/api/rename":
            payload = self._read_json()
            serial = self._payload_serial(payload)
            old = remote_path(str(payload.get("oldPath") or ""))
            new = remote_path(str(payload.get("newPath") or ""))
            code, out, err = app.shell(serial, f"mv {shlex.quote(old)} {shlex.quote(new)}")
            if code != 0:
                raise AdbSpyError(err.strip() or out.strip() or "重命名失败")
            self._send_json({"message": "Renamed successfully"})
            return
        if path == "/api/delete":
            serial = self._serial(query)
            remote = remote_path(self._query(query, "path"))
            code, out, err = app.shell(serial, f"rm -rf {shlex.quote(remote)}")
            if code != 0:
                raise AdbSpyError(err.strip() or out.strip() or "删除失败")
            self._send_json({"message": "Deleted successfully"})
            return
        if path == "/api/upload":
            self._api_upload()
            return
        raise AdbSpyError("未知 API")

    def _api_upload(self) -> None:
        app = self.server.app  # type: ignore[attr-defined]
        content_type = self.headers.get("Content-Type") or ""
        if "multipart/form-data" not in content_type:
            raise AdbSpyError("上传必须使用 multipart/form-data")
        body = self._read_body(_MAX_UPLOAD)
        raw = (
            b"Content-Type: "
            + content_type.encode("latin-1", errors="replace")
            + b"\r\nMIME-Version: 1.0\r\n\r\n"
            + body
        )
        try:
            message = BytesParser(policy=default).parsebytes(raw)
        except Exception as exc:
            raise AdbSpyError(f"解析上传表单失败: {exc}") from exc
        fields: Dict[str, str] = {}
        file_data: Optional[bytes] = None
        filename = ""
        for part in message.iter_parts():
            name = part.get_param("name", header="content-disposition") or ""
            if name == "file":
                filename = os.path.basename(part.get_filename() or "")
                file_data = part.get_payload(decode=True) or b""
            elif name in ("serial", "path"):
                fields[name] = (part.get_payload(decode=True) or b"").decode(
                    "utf-8", errors="replace"
                )
        serial = fields.get("serial", "")
        if not _valid_serial(serial):
            raise AdbSpyError("无效的 device serial")
        remote = remote_path(fields.get("path", ""))
        if not filename or filename in (".", "..") or file_data is None:
            raise AdbSpyError("上传缺少文件")
        temp = tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(filename)[1])
        try:
            temp.write(file_data)
            temp.close()
            target = remote.rstrip("/") + "/" + filename
            code, out, err = app.run(["-s", serial, "push", temp.name, target], timeout=180)
            if code != 0:
                raise AdbSpyError(err.strip() or out.strip() or "上传失败")
        finally:
            try:
                os.unlink(temp.name)
            except OSError:
                pass
        self._send_bytes(b"Upload successful", "text/plain; charset=utf-8")

    def _api_info(self, kind: str, serial: str) -> None:
        app = self.server.app  # type: ignore[attr-defined]
        if kind == "contacts":
            out = app.ok_shell(
                serial,
                "content query --uri content://com.android.contacts/data/phones "
                "--projection display_name:data1",
            )
            self._send_json({"data": _parse_contacts(out), "raw": out})
            return
        if kind == "sms":
            command = (
                "content query --uri content://sms "
                "--projection address:body:date"
            )
            code, out, err = app.shell(serial, command)
            if code != 0:
                code, out, err = app.shell(serial, "content query --uri content://sms")
            self._send_json({"data": _parse_sms(out), "raw": out or err})
            return
        if kind in ("location", "wifi", "battery", "cpu"):
            key = {"location": "location", "wifi": "wifi", "battery": "battery", "cpu": "cpuinfo"}[kind]
            out = app.ok_shell(serial, f"dumpsys {key}")
            self._send_json({"data": None, "raw": out})
            return
        if kind in ("version", "model"):
            prop = "ro.build.version.release" if kind == "version" else "ro.product.model"
            out = app.ok_shell(serial, f"getprop {prop}").strip()
            self._send_json({"data": out, "raw": out})
            return
        raise AdbSpyError("未知信息类型")

    # -- WebSocket terminal ---------------------------------------------

    def _websocket(self) -> None:
        app = self.server.app  # type: ignore[attr-defined]
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        serial = (query.get("serial") or [""])[0]
        if not _valid_serial(serial):
            self._error("无效的 device serial", 400)
            return
        if not self._authorized():
            self._error("未授权：请从 Badger 启动 ADBSpy", 401)
            return
        origin = (self.headers.get("Origin") or "").strip()
        if origin and not _origin_ok(origin, app.port):
            self._error("拒绝跨站 WebSocket Origin", 403)
            return
        key = self.headers.get("Sec-WebSocket-Key") or ""
        if not key:
            self._error("缺少 Sec-WebSocket-Key", 400)
            return
        accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        self._terminal_loop(serial)

    def _terminal_loop(self, serial: str) -> None:
        app = self.server.app  # type: ignore[attr-defined]
        try:
            proc = app.open_terminal(serial)
        except AdbSpyError as exc:
            try:
                self._ws_send(0x1, str(exc).encode("utf-8"))
                self._ws_send(0x8, b"")
            except Exception:
                pass
            return
        send_lock = threading.Lock()
        closed = threading.Event()

        def send(opcode: int, payload: bytes) -> None:
            with send_lock:
                if closed.is_set():
                    return
                self._ws_send(opcode, payload)

        def pump(stream) -> None:
            try:
                while not closed.is_set():
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    send(0x2, chunk)
            except Exception:
                pass

        def waiter() -> None:
            proc.wait()
            try:
                send(0x8, b"")
            except Exception:
                pass
            time.sleep(0.05)
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass

        threads = [
            threading.Thread(target=pump, args=(proc.stdout,), daemon=True),
            threading.Thread(target=pump, args=(proc.stderr,), daemon=True),
            threading.Thread(target=waiter, daemon=True),
        ]
        for thread in threads:
            thread.start()
        try:
            while not closed.is_set():
                opcode, payload = self._ws_read()
                if opcode == 0x8:
                    break
                if opcode == 0x9:
                    send(0xA, payload)
                    continue
                if opcode == 0xA:
                    continue
                if opcode in (0x1, 0x2):
                    payload = payload.replace(b"\r", b"\n")
                    if proc.stdin is not None:
                        proc.stdin.write(payload)
                        proc.stdin.flush()
        except Exception:
            pass
        finally:
            closed.set()
            try:
                if proc.poll() is None:
                    proc.terminate()
            except Exception:
                pass
            try:
                send(0x8, b"")
            except Exception:
                pass
            app.release_terminal(proc)

    def _ws_read(self) -> Tuple[int, bytes]:
        header = self._ws_read_exact(2)
        opcode = header[0] & 0x0F
        masked = bool(header[1] & 0x80)
        length = header[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._ws_read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._ws_read_exact(8))[0]
        if length > 4 * 1024 * 1024:
            raise AdbSpyError("WebSocket 帧过大")
        mask = self._ws_read_exact(4) if masked else b""
        payload = self._ws_read_exact(length) if length else b""
        if masked:
            payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        return opcode, payload

    def _ws_read_exact(self, count: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < count:
            chunk = self.rfile.read(count - len(chunks))
            if not chunk:
                raise ConnectionError("WebSocket 连接已关闭")
            chunks.extend(chunk)
        return bytes(chunks)

    def _ws_send(self, opcode: int, payload: bytes) -> None:
        length = len(payload)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(length)
        elif length < 65536:
            header.append(126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", length))
        self.wfile.write(bytes(header) + payload)
        self.wfile.flush()

    # -- small helpers ---------------------------------------------------

    def _query(self, query: Dict[str, List[str]], key: str) -> str:
        return (query.get(key) or [""])[0]

    def _serial(self, query: Dict[str, List[str]]) -> str:
        serial = self._query(query, "serial")
        if not _valid_serial(serial):
            raise AdbSpyError("无效的 device serial")
        return serial

    def _payload_serial(self, payload: Dict[str, Any]) -> str:
        serial = str(payload.get("serial") or "")
        if not _valid_serial(serial):
            raise AdbSpyError("无效的 device serial")
        return serial


def _too_large_message(limit: int) -> str:
    return f"文件超过 {limit // 1024 // 1024} MiB，已阻止读取/下载"


def _download_filename(remote: str) -> str:
    name = os.path.basename(remote) or "download.bin"
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    if not name or name in (".", ".."):
        name = "download.bin"
    return name


def _content_disposition(name: str) -> str:
    ascii_name = "".join(
        ch if 32 <= ord(ch) < 127 and ch not in '"\\' else "_" for ch in name
    ).strip("_") or "download.bin"
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{urllib.parse.quote(name, safe='')}"


def _view_type(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    return {
        ".txt": "text/plain; charset=utf-8",
        ".log": "text/plain; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".xml": "text/xml; charset=utf-8",
        ".html": "text/plain; charset=utf-8",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".gif": "image/gif",
    }.get(ext, "application/octet-stream")


def _origin_ok(origin: str, port: int) -> bool:
    try:
        parsed = urllib.parse.urlsplit(origin)
        hostname = parsed.hostname
        # ``parsed.port`` raises ValueError for invalid/out-of-range ports.
        effective = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if hostname not in ("127.0.0.1", "localhost", "::1"):
        return False
    return effective == port
