"""ADBSpy loopback server tests; no device or adb binary required."""
import base64
import http.client
import json
import os
import shlex
import socket
import struct
import subprocess
import sys
import urllib.parse

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.adbspy import AdbSpyError, AdbSpyServer, parse_ls, remote_path

DEVICE_FILES = {
    "/sdcard/hello.txt": b"hello\n",
    "/sdcard/binary.txt": b"abc\x00def",
    "/sdcard/huge.txt": b"x" * (2 * 1024 * 1024 + 1),
}
PUSHED = {}


def fake_runner(args, timeout):
    if args == ["devices", "-l"]:
        return (
            0,
            "List of devices attached\n"
            "emulator-5554\tdevice product:sdk model:Pixel_7 device:emu transport_id:1\n",
            "",
        )
    if args[:2] == ["-s", "emulator-5554"]:
        if args[2:4] == ["exec-out", "cat"]:
            data = DEVICE_FILES.get(args[4])
            if data is None:
                return 1, "", f"cat: {args[4]}: No such file or directory"
            return 0, data.decode("utf-8", errors="replace"), ""
        if args[2] == "push":
            with open(args[3], "rb") as handle:
                data = handle.read()
            DEVICE_FILES[args[4]] = data
            PUSHED[args[4]] = data
            return 0, "1 file pushed\n", ""
        command = args[-1]
        if command.startswith("wc -c < "):
            path = shlex.split(command[len("wc -c < "):])[0]
            data = DEVICE_FILES.get(path)
            if data is None:
                return 1, "", f"wc: {path}: No such file or directory"
            return 0, f"{len(data)}\n", ""
        if command.startswith("ls -l "):
            return (
                0,
                "total 8\n"
                "drwxr-xr-x 2 root root 4096 2026-01-02 03:04 Download\n"
                "-rw-r--r-- 1 root root 123 2026-01-02 03:04 hello.txt\n",
                "",
            )
        if command.startswith("getprop ro.product.model"):
            return 0, "Pixel 7\n", ""
        if command.startswith("getprop ro.build.version.release"):
            return 0, "14\n", ""
        if command.startswith("dumpsys battery"):
            return 0, "Current Battery Service state:\n  level: 88\n", ""
        if command.startswith("content query"):
            return 0, "Row: 0 display_name=Alice, data1=10086\n", ""
        if command.startswith("echo "):
            return 0, command[5:] + "\n", ""
        if command.startswith("mv "):
            return 0, "", ""
        if command.startswith("rm -rf "):
            return 0, "", ""
        return 0, "ok\n", ""
    if args[:1] == ["connect"]:
        return 0, "connected to 192.0.2.10:5555\n", ""
    return 1, "", "unexpected command"


def test_parse_ls_handles_dirs_files_and_spaces():
    entries = parse_ls(
        "total 12\n"
        "drwxr-xr-x 2 root root 4096 2026-01-02 03:04 Download\n"
        "-rw-r--r-- 1 root root 123 2026-01-02 03:04 hello world.txt\n"
        "lrwxrwxrwx 1 root root 21 2026-01-02 03:04 sdcard -> /storage/self/primary\n"
    )
    assert [entry["name"] for entry in entries] == [
        "Download",
        "hello world.txt",
        "sdcard",
    ]
    assert entries[0]["is_dir"] is True
    assert entries[0]["size"] == "4096"
    assert entries[1]["is_dir"] is False
    assert entries[1]["size"] == "123"
    assert entries[2]["is_dir"] is True


def test_remote_path_normalizes_and_protects_root():
    assert remote_path("/sdcard/../sdcard/./Download") == "/sdcard/Download"
    assert remote_path("/", protect=False) == "/"
    with pytest.raises(AdbSpyError):
        remote_path("/")
    with pytest.raises(AdbSpyError):
        remote_path("sdcard")


_DEFAULT_DEVICE_FILES = dict(DEVICE_FILES)


@pytest.fixture(autouse=True)
def reset_device_files():
    DEVICE_FILES.clear()
    DEVICE_FILES.update(_DEFAULT_DEVICE_FILES)
    PUSHED.clear()


@pytest.fixture()
def spy():
    server = AdbSpyServer(adb_path="adb", runner=fake_runner)
    url = server.start()
    yield server, url
    server.stop()


def _cookie(server, url):
    assert server.running
    port = server.port
    token = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["token"][0]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request("GET", "/?token=" + token)
    response = connection.getresponse()
    body = response.read()
    assert response.status == 302, body
    cookie_header = response.getheader("Set-Cookie")
    assert "HttpOnly" in cookie_header
    assert "SameSite=Strict" in cookie_header
    value = cookie_header.split(";", 1)[0]
    connection.close()
    return value


def _request(server, method, path, cookie="", body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    merged = dict(headers or {})
    if cookie:
        merged["Cookie"] = cookie
    connection.request(method, path, body=body, headers=merged)
    response = connection.getresponse()
    payload = response.read()
    result = (response.status, dict(response.getheaders()), payload)
    connection.close()
    return result


def test_adbspy_requires_token_and_exchanges_it_for_cookie(spy):
    server, url = spy
    status, _, body = _request(server, "GET", "/api/devices")
    assert status == 401
    assert "未授权" in json.loads(body)["error"]

    status, _, body = _request(server, "GET", "/")
    assert status == 403
    assert "Badger" in body.decode("utf-8")

    status, _, body = _request(server, "GET", "/?token=wrong")
    assert status == 403

    cookie = _cookie(server, url)
    status, headers, body = _request(server, "GET", "/", cookie=cookie)
    assert status == 200
    assert "ADBSpy" in body.decode("utf-8")
    assert headers["Content-Type"].startswith("text/html")

    status, _, body = _request(server, "GET", "/api/devices", cookie=cookie)
    assert status == 200
    devices = json.loads(body)
    assert devices == [{"serial": "emulator-5554", "state": "device", "model": "Pixel 7"}]

    token = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["token"][0]
    status, _, body = _request(
        server, "GET", "/api/devices", headers={"X-Badger-Token": token}
    )
    assert status == 200
    assert json.loads(body)[0]["serial"] == "emulator-5554"


def test_adbspy_static_assets_and_traversal(spy):
    server, url = spy
    cookie = _cookie(server, url)
    status, headers, body = _request(server, "GET", "/lib/xterm.js", cookie=cookie)
    assert status == 200
    assert "javascript" in headers["Content-Type"]
    assert len(body) > 100

    for path in ("/..%2f..%2fsrc%2fadbspy.py", "/%2e%2e/%2e%2e/src/adbspy.py"):
        status, _, body = _request(server, "GET", path, cookie=cookie)
        assert status == 404
        assert b"adbspy.py" not in body
        assert b"class AdbSpyServer" not in body


def test_adbspy_files_shell_and_info(spy):
    server, url = spy
    cookie = _cookie(server, url)
    status, _, body = _request(
        server, "GET", "/api/files?serial=emulator-5554&path=/sdcard", cookie=cookie
    )
    assert status == 200
    files = json.loads(body)
    assert files[0]["name"] == "Download" and files[0]["is_dir"] is True
    assert files[1]["name"] == "hello.txt" and files[1]["size"] == "123"

    status, _, body = _request(
        server,
        "POST",
        "/api/shell",
        cookie=cookie,
        body=json.dumps({"serial": "emulator-5554", "command": "echo hi"}),
        headers={"Content-Type": "application/json"},
    )
    assert status == 200
    assert json.loads(body) == {"output": "hi\n"}

    status, _, body = _request(
        server, "GET", "/api/info/model?serial=emulator-5554", cookie=cookie
    )
    assert status == 200
    assert json.loads(body)["data"] == "Pixel 7"

    status, _, body = _request(
        server, "GET", "/api/info/battery?serial=emulator-5554", cookie=cookie
    )
    assert status == 200
    assert "level: 88" in json.loads(body)["raw"]


def test_adbspy_reads_and_saves_text_file(spy):
    server, url = spy
    cookie = _cookie(server, url)
    status, _, body = _request(
        server,
        "GET",
        "/api/file?serial=emulator-5554&path=/sdcard/hello.txt",
        cookie=cookie,
    )
    assert status == 200
    data = json.loads(body)
    assert data == {"path": "/sdcard/hello.txt", "content": "hello\n", "size": 6}

    content = "你好\nworld\n"
    status, _, body = _request(
        server,
        "POST",
        "/api/file",
        cookie=cookie,
        body=json.dumps(
            {
                "serial": "emulator-5554",
                "path": "/sdcard/hello.txt",
                "content": content,
            }
        ),
        headers={"Content-Type": "application/json"},
    )
    assert status == 200
    assert json.loads(body)["size"] == len(content.encode("utf-8"))
    assert PUSHED["/sdcard/hello.txt"] == content.encode("utf-8")

    status, _, body = _request(
        server,
        "GET",
        "/api/file?serial=emulator-5554&path=/sdcard/hello.txt",
        cookie=cookie,
    )
    assert status == 200
    assert json.loads(body)["content"] == content


def test_adbspy_rejects_unsafe_or_binary_edits(spy, monkeypatch):
    server, url = spy
    cookie = _cookie(server, url)

    status, _, body = _request(
        server,
        "GET",
        "/api/file?serial=emulator-5554&path=/sdcard/binary.txt",
        cookie=cookie,
    )
    assert status == 400
    assert "NUL" in json.loads(body)["error"]

    status, _, body = _request(
        server,
        "GET",
        "/api/file?serial=emulator-5554&path=/sdcard/huge.txt",
        cookie=cookie,
    )
    assert status == 400
    assert "2 MiB" in json.loads(body)["error"]

    monkeypatch.setattr(server, "binary", lambda args, timeout=120: b"\xff")
    status, _, body = _request(
        server,
        "GET",
        "/api/file?serial=emulator-5554&path=/sdcard/hello.txt",
        cookie=cookie,
    )
    assert status == 400
    assert "UTF-8" in json.loads(body)["error"]

    status, _, body = _request(
        server,
        "GET",
        "/api/file?serial=emulator-5554&path=/data",
        cookie=cookie,
    )
    assert status == 400
    assert "受保护" in json.loads(body)["error"]

    status, _, body = _request(
        server,
        "POST",
        "/api/file",
        cookie=cookie,
        body=json.dumps(
            {
                "serial": "emulator-5554",
                "path": "/sdcard/hello.txt",
                "content": "bad\x00text",
            }
        ),
        headers={"Content-Type": "application/json"},
    )
    assert status == 400
    assert "NUL" in json.loads(body)["error"]

    status, _, _ = _request(
        server,
        "GET",
        "/api/file?serial=emulator-5554&path=/sdcard/hello.txt",
    )
    assert status == 401

    status, _, body = _request(
        server,
        "GET",
        "/api/file?serial=bad%3Bserial&path=/sdcard/hello.txt",
        cookie=cookie,
    )
    assert status == 400
    assert "无效" in json.loads(body)["error"]


def test_adbspy_rejects_protected_delete_path(spy):
    server, url = spy
    cookie = _cookie(server, url)
    status, _, body = _request(
        server, "POST", "/api/delete?serial=emulator-5554&path=/data", cookie=cookie
    )
    assert status == 400
    assert "受保护" in json.loads(body)["error"]

    status, _, body = _request(
        server,
        "POST",
        "/api/delete?serial=emulator-5554&path=/sdcard/../data",
        cookie=cookie,
    )
    assert status == 400
    assert "受保护" in json.loads(body)["error"]


def _ws_frame(opcode, payload):
    mask = b"\x01\x02\x03\x04"
    length = len(payload)
    header = bytearray([0x80 | opcode])
    if length < 126:
        header.append(0x80 | length)
    else:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    body = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return bytes(header) + mask + body


def _ws_recv(connection, count):
    data = b""
    while len(data) < count:
        chunk = connection.recv(count - len(data))
        if not chunk:
            raise ConnectionError("socket closed")
        data += chunk
    return data


def _ws_read(connection):
    header = _ws_recv(connection, 2)
    opcode = header[0] & 0x0F
    length = header[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _ws_recv(connection, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _ws_recv(connection, 8))[0]
    payload = _ws_recv(connection, length) if length else b""
    return opcode, payload


def test_adbspy_websocket_terminal(spy):
    server, url = spy
    token = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["token"][0]
    echo = (
        "import sys\n"
        "while True:\n"
        "    data = sys.stdin.buffer.read(1)\n"
        "    if not data:\n"
        "        break\n"
        "    sys.stdout.buffer.write(data.upper())\n"
        "    sys.stdout.buffer.flush()\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", echo],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    server.open_terminal = lambda serial: proc
    server.release_terminal = lambda p: None

    key = base64.b64encode(b"0123456789abcdef").decode("ascii")
    connection = socket.create_connection(("127.0.0.1", server.port), timeout=10)
    request = (
        "GET /api/ws/shell?serial=emulator-5554 HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{server.port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"Origin: http://127.0.0.1:{server.port}\r\n"
        f"Cookie: adbspy_token={token}\r\n\r\n"
    )
    connection.sendall(request.encode("ascii"))
    response = b""
    while b"\r\n\r\n" not in response:
        response += connection.recv(4096)
    assert b"101 Switching Protocols" in response, response

    connection.sendall(_ws_frame(0x1, b"hello\r"))
    received = b""
    opcode = 0
    while b"HELLO\n" not in received:
        opcode, payload = _ws_read(connection)
        if opcode != 0x2:
            break
        received += payload
    assert opcode == 0x2
    assert received == b"HELLO\n"

    connection.sendall(_ws_frame(0x8, b""))
    connection.close()
    server.stop()
    if proc.poll() is None:
        proc.terminate()
    proc.wait(timeout=5)


def test_remote_path_collapses_double_slash_before_protection():
    assert remote_path("//sdcard/hello.txt") == "/sdcard/hello.txt"
    for value in ("//", "//data", "//system", "//data/", "///data"):
        with pytest.raises(AdbSpyError):
            remote_path(value)


def test_adbspy_non_ascii_token_is_rejected_without_crashing(spy):
    server, url = spy
    assert server.token_ok("é") is False
    assert server.token_ok("\ufffd") is False
    status, _, _ = _request(
        server,
        "GET",
        "/api/devices",
        headers={"X-Badger-Token": "é"},
    )
    assert status == 401
    status, _, _ = _request(server, "GET", "/api/devices?token=%ff")
    assert status == 401


def test_adbspy_download_header_is_sanitized(spy):
    server, url = spy
    cookie = _cookie(server, url)
    devious = "/sdcard/a\r\nX-Injected: yes"
    DEVICE_FILES[devious] = b"payload"
    status, headers, body = _request(
        server,
        "GET",
        "/api/download?serial=emulator-5554&path=" + urllib.parse.quote(devious, safe="/"),
        cookie=cookie,
    )
    assert status == 200
    assert body == b"payload"
    lowered = {key.lower(): value for key, value in headers.items()}
    assert "x-injected" not in lowered
    disposition = lowered.get("content-disposition", "")
    assert "\r" not in disposition and "\n" not in disposition
    assert 'filename="aX-Injected: yes"' in disposition

    unicode_path = "/sdcard/中文截图.png"
    DEVICE_FILES[unicode_path] = b"png"
    status, headers, body = _request(
        server,
        "GET",
        "/api/download?serial=emulator-5554&path=" + urllib.parse.quote(unicode_path, safe="/"),
        cookie=cookie,
    )
    assert status == 200 and body == b"png"
    lowered = {key.lower(): value for key, value in headers.items()}
    disposition = lowered.get("content-disposition", "")
    assert disposition.isascii()
    assert "filename*=UTF-8''" in disposition


def test_adbspy_origin_ok_handles_invalid_ports():
    from src.adbspy import _origin_ok

    assert _origin_ok("http://127.0.0.1:1234", 1234) is True
    assert _origin_ok("http://127.0.0.1:99999", 1234) is False
    assert _origin_ok("http://127.0.0.1:abc", 1234) is False


def test_adbspy_binary_enforces_size_limit(monkeypatch):
    import io

    import src.adbspy as adbspy

    server = AdbSpyServer(adb_path="adb", runner=lambda args, timeout: (0, "x" * 100, ""))
    with pytest.raises(AdbSpyError):
        server.binary(["-s", "emulator-5554", "exec-out", "cat", "/sdcard/big"], limit=10)

    class FakePopen:
        def __init__(self, *args, **kwargs):
            self.stdout = io.BytesIO(b"x" * 100)
            self.stderr = io.BytesIO(b"")
            self.returncode = 0
            self.killed = False

        def wait(self, timeout=None):
            return 0

        def kill(self):
            self.killed = True

    monkeypatch.setattr(adbspy.subprocess, "Popen", FakePopen)
    server2 = AdbSpyServer(adb_path="adb")
    with pytest.raises(AdbSpyError):
        server2.binary(["-s", "emulator-5554", "exec-out", "cat", "/sdcard/big"], limit=10)
