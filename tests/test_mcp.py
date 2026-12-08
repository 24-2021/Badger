import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.automation import AutomationSession
from src.crypto_tools import transform_payload
from src.mcp_server import McpHttpServer


def _run_mcp(requests):
    payload = "\n".join(json.dumps(item, ensure_ascii=False) for item in requests) + "\n"
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "mcp_server.py")],
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        timeout=60,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    return [json.loads(line) for line in lines], proc.stderr


def test_mcp_initialize_and_tools_list():
    responses, stderr = _run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1"},
                },
            },
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
    )
    assert len(responses) == 2, (responses, stderr)
    init = responses[0]
    assert init["id"] == 1
    assert init["result"]["protocolVersion"] == "2024-11-05"
    assert init["result"]["serverInfo"]["name"] == "Badger"
    tools = responses[1]["result"]["tools"]
    assert len(tools) == 68
    names = {tool["name"] for tool in tools}
    assert {"system_status", "emulator_start", "capture_start", "capture_poll", "apk_analyze", "security_checklist", "security_report"} <= names
    assert {"auto_device", "auto_reverse", "auto_capture", "auto_hook", "auto_api_recon", "auto_app_pentest"} <= names
    assert {"traffic_search", "traffic_get", "http_send", "http_replay"} <= names
    assert {"api_surface", "api_scan", "apk_decompile", "hook_generate"} <= names
    assert {"adbspy_start", "adbspy_stop", "adbspy_status"} <= names
    for tool in tools:
        assert tool["inputSchema"]["type"] == "object"
        assert isinstance(tool["description"], str) and tool["description"]


def test_mcp_tool_call_hooks_list():
    responses, stderr = _run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
            },
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "hooks_list", "arguments": {}},
            },
        ]
    )
    assert len(responses) == 3, (responses, stderr)
    result = responses[2]["result"]
    assert result["isError"] is False
    text = result["content"][0]["text"]
    payload = json.loads(text)
    assert payload["hooks"]
    assert any(item["filename"] == "http_trace.js" for item in payload["hooks"])


def test_mcp_crypto_tools():
    responses, stderr = _run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "crypto_analyze",
                    "arguments": {
                        "data": '{"data":"QUJDREVGR0hJSktMTU5PUA==","sign":"' + "a" * 64 + '"}',
                        "content_type": "application/json",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "crypto_transform",
                    "arguments": {
                        "data": "00112233445566778899aabbccddeeff",
                        "action": "encrypt",
                        "algorithm": "AES",
                        "mode": "ECB",
                        "padding": "none",
                        "key": "000102030405060708090a0b0c0d0e0f",
                        "key_format": "hex",
                        "input_format": "hex",
                        "output_format": "hex",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "crypto_transform",
                    "arguments": {
                        "data": "69c4e0d86a7b0430d8cdb78070b4c55a",
                        "action": "decrypt",
                        "algorithm": "AES",
                        "mode": "ECB",
                        "padding": "none",
                        "key": "000102030405060708090a0b0c0d0e0f",
                        "key_format": "hex",
                        "input_format": "hex",
                        "output_format": "hex",
                    },
                },
            },
        ]
    )
    assert len(responses) == 4, (responses, stderr)
    analysis = json.loads(responses[1]["result"]["content"][0]["text"])
    assert analysis["ok"] is True
    assert analysis["fields"]
    assert any(item["suspected"] for item in analysis["fields"])
    encrypted = json.loads(responses[2]["result"]["content"][0]["text"])
    assert encrypted["ok"] is True
    assert encrypted["output"] == "69c4e0d86a7b0430d8cdb78070b4c55a"
    decrypted = json.loads(responses[3]["result"]["content"][0]["text"])
    assert decrypted["ok"] is True
    assert decrypted["output"] == "00112233445566778899aabbccddeeff"


def test_mcp_crypto_analyze_matches_events_and_transform_uses_event():
    key = "31323334353637383930313233343536"
    iv = "6162636465666768696a6b6c6d6e6f70"
    plaintext = "mcp dynamic payload"
    encrypted = transform_payload(
        plaintext,
        "encrypt",
        "AES",
        "CBC",
        "pkcs7",
        key=key,
        key_format="hex",
        iv=iv,
        iv_format="hex",
        input_format="text",
        output_format="base64",
    )
    assert encrypted["ok"] is True, encrypted
    event = {
        "op": "Cipher.doFinal",
        "opmode": "ENCRYPT",
        "algorithm": "AES/CBC/PKCS5Padding",
        "mode": "CBC",
        "padding": "PKCS5Padding",
        "key_hex": key,
        "iv_hex": iv,
        "output_hex": encrypted["hex"],
    }
    body = json.dumps({"data": encrypted["output"]})
    responses, stderr = _run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "crypto_analyze",
                    "arguments": {
                        "data": body,
                        "content_type": "application/json",
                        "events": [event],
                        "target": "resp",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "crypto_transform",
                    "arguments": {
                        "data": encrypted["hex"],
                        "action": "decrypt",
                        "event": event,
                        "input_format": "hex",
                        "output_format": "text",
                    },
                },
            },
        ]
    )
    assert len(responses) == 3, (responses, stderr)
    analysis = json.loads(responses[1]["result"]["content"][0]["text"])
    assert analysis["ok"] is True
    assert analysis["summary"]["matches"] == 1
    assert analysis["matches"][0]["path"] == "$.data"
    assert plaintext in analysis["matches"][0]["decrypt"]["text"]
    decrypted = json.loads(responses[2]["result"]["content"][0]["text"])
    assert decrypted["ok"] is True
    assert decrypted["output"] == plaintext


def test_mcp_unknown_tool_returns_error():
    responses, stderr = _run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "does_not_exist", "arguments": {}},
            }
        ]
    )
    assert len(responses) == 1, (responses, stderr)
    assert responses[0]["result"]["isError"] is True
    assert "未知工具" in responses[0]["result"]["content"][0]["text"]


def test_mcp_forces_utf8_stdio_on_windows():
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "不存在", "arguments": {}},
        },
        ensure_ascii=False,
    ) + "\n"
    env = os.environ.copy()
    env["PYTHONUTF8"] = "0"
    env["PYTHONIOENCODING"] = "gbk"
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "mcp_server.py")],
        input=payload.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=60,
        cwd=ROOT,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    response = json.loads(proc.stdout.decode("utf-8"))
    assert "未知工具" in response["result"]["content"][0]["text"]


def test_mcp_http_roundtrip():
    session = AutomationSession(on_event=lambda event: None)
    server = McpHttpServer(session, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def post(request):
        body = json.dumps(request, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            server.url,
            data=body,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=20) as response:
            assert response.status == 200
            return json.load(response)

    try:
        with urllib.request.urlopen(server.url.replace("/mcp", "/health"), timeout=5) as response:
            health = json.load(response)
        assert health["ok"] is True
        assert health["tools"] == 68

        evil = urllib.request.Request(
            server.url,
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": "http://evil.example"},
        )
        try:
            urllib.request.urlopen(evil, timeout=5)
            raise AssertionError("cross-origin POST should be rejected")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403

        init = post(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
            }
        )
        assert init["result"]["serverInfo"]["name"] == "Badger"
        assert init["result"]["protocolVersion"] == "2024-11-05"

        tools = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert len(tools["result"]["tools"]) == 68

        hooks = post(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "hooks_list", "arguments": {}},
            }
        )
        result = hooks["result"]
        assert result["isError"] is False
        assert json.loads(result["content"][0]["text"])["hooks"]
    finally:
        server.shutdown()
        session.close()
        thread.join(timeout=5)


def test_mcp_security_checklist_tool():
    responses, stderr = _run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "security_checklist", "arguments": {}},
            },
        ]
    )
    assert len(responses) == 2, (responses, stderr)
    payload = json.loads(responses[1]["result"]["content"][0]["text"])
    assert payload["total"] == 41
    assert all(item["status"] == "not_tested" for item in payload["items"])


def test_mcp_tool_calls_are_traced_on_stderr(mcp_log_file):
    responses, stderr = _run_mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1"},
                },
            },
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "crypto_transform",
                    "arguments": {
                        "data": "00112233445566778899aabbccddeeff",
                        "action": "encrypt",
                        "algorithm": "AES",
                        "mode": "ECB",
                        "padding": "none",
                        "key": "000102030405060708090a0b0c0d0e0f",
                        "key_format": "hex",
                        "input_format": "hex",
                        "output_format": "hex",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "no_such_tool", "arguments": {}},
            },
        ]
    )
    assert len(responses) == 4, (responses, stderr)
    assert "[mcp] initialize pytest 1" in stderr
    assert "[mcp] tools/list -> 68 tools" in stderr
    assert "[mcp] -> crypto_transform" in stderr
    ok_line = [line for line in stderr.splitlines() if line.startswith("[mcp] <- crypto_transform ok")]
    assert ok_line, stderr
    assert "ms" in ok_line[0] and "B" in ok_line[0]
    assert "[mcp] <- no_such_tool error" in stderr

    # The same lines reach the file the GUI log page tails.
    with open(mcp_log_file, encoding="utf-8") as handle:
        written = handle.read().splitlines()
    assert "[mcp] initialize pytest 1 protocol=2024-11-05" in written
    assert "[mcp] tools/list -> 68 tools" in written
    assert any(line.startswith("[mcp] <- crypto_transform ok") for line in written)
    assert any(line.startswith("[mcp] <- no_such_tool error") for line in written)


def test_mcp_log_note_appends_without_stderr(mcp_log_file):
    import io
    from contextlib import redirect_stderr

    from src.mcp_log import note

    buffer = io.StringIO()
    with redirect_stderr(buffer):
        note("启动 MCP HTTP 服务: http://127.0.0.1:8765/mcp")
    assert buffer.getvalue() == ""
    with open(mcp_log_file, encoding="utf-8") as handle:
        assert handle.read().splitlines() == ["[mcp] 启动 MCP HTTP 服务: http://127.0.0.1:8765/mcp"]


def test_mcp_log_line_format_and_levels():
    from src.mcp_log import level_of, strip_prefix

    assert strip_prefix("[mcp] -> app_list {}") == "-> app_list {}"
    assert strip_prefix("plain line") == "plain line"
    assert strip_prefix("[mcp]") == ""
    assert level_of("<- app_list ok 12ms 3B") == "info"
    assert level_of("Traceback (most recent call last):") == "error"
    assert level_of("failed to connect") == "error"
    assert level_of("warning: deprecated option") == "warning"


def test_mcp_http_send_and_replay_roundtrip():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _reply(self, status, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            self._reply(200, {"path": self.path, "replay": self.headers.get("X-Replay", "")})

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length)
            self._reply(201, {"echo": data.decode("utf-8"), "auth": self.headers.get("Authorization", "")})

        def log_message(self, *args):  # pragma: no cover - silence test server
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        responses, stderr = _run_mcp(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "http_send",
                        "arguments": {
                            "method": "POST",
                            "url": f"{base}/login",
                            "headers": "Authorization: Bearer t1\r\nContent-Type: application/json",
                            "body": '{"u":"a"}',
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "traffic_search",
                        "arguments": {"host": "127.0.0.1", "source": "mcp"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "http_replay",
                        "arguments": {
                            "id": 1,
                            "method": "GET",
                            "url": f"{base}/profile?uid=2",
                            "set_headers": {"X-Replay": "yes"},
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "traffic_get", "arguments": {"id": 1}},
                },
            ]
        )
    finally:
        server.shutdown()

    assert len(responses) == 5, (responses, stderr)
    sent = responses[1]["result"]["structuredContent"]
    assert sent["status"] == 201 and sent["source"] == "mcp"
    assert json.loads(sent["resp_body"])["echo"] == '{"u":"a"}'

    search = responses[2]["result"]["structuredContent"]
    assert search["total"] == 1 and search["events"][0]["id"] == 1

    replay = responses[3]["result"]["structuredContent"]
    assert replay["status"] == 200 and replay["source"] == "mcp-replay"
    assert replay["replay_of"] == 1 and replay["url"].endswith("/profile?uid=2")
    assert "X-Replay: yes" in replay["req_headers"]

    stored = responses[4]["result"]["structuredContent"]
    assert stored["method"] == "POST" and "Bearer t1" in stored["req_headers"]


def _http_status(server, method, path, headers=None, skip_host=False, body=None):
    import http.client

    conn = http.client.HTTPConnection(server.host, server.port, timeout=10)
    try:
        conn.putrequest(method, path, skip_host=skip_host)
        for key, value in (headers or {}).items():
            conn.putheader(key, value)
        conn.endheaders(body)
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def test_mcp_http_rejects_foreign_host_and_origin_on_all_methods():
    session = AutomationSession(on_event=lambda event: None)
    server = McpHttpServer(session, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # DNS-rebinding style request: loopback socket, attacker-controlled Host.
        assert _http_status(server, "GET", "/health", {"Host": "evil.example"}, skip_host=True) == 403
        assert (
            _http_status(
                server,
                "POST",
                "/mcp",
                {"Host": "evil.example", "Content-Type": "application/json", "Content-Length": "2"},
                skip_host=True,
                body=b"{}",
            )
            == 403
        )
        # Cross-origin GET (SSE stream) must be refused as well as POST.
        assert _http_status(server, "GET", "/sse", {"Origin": "http://evil.example"}) == 403
        assert _http_status(server, "DELETE", "/mcp", {"Origin": "http://evil.example"}) == 403
        # Legitimate loopback clients keep working.
        assert _http_status(server, "GET", "/health") == 200
        assert _http_status(server, "GET", "/health", {"Origin": "http://localhost:3000"}) == 200
        assert (
            _http_status(
                server, "GET", "/health", {"Host": f"localhost:{server.port}"}, skip_host=True
            )
            == 200
        )
    finally:
        server.shutdown()
        session.close()


def test_mcp_http_rejects_oversized_request_body():
    from src.mcp_server import MAX_REQUEST_BYTES

    session = AutomationSession(on_event=lambda event: None)
    server = McpHttpServer(session, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status = _http_status(
            server,
            "POST",
            "/mcp",
            {"Content-Type": "application/json", "Content-Length": str(MAX_REQUEST_BYTES + 1)},
        )
        assert status == 413
    finally:
        server.shutdown()
        session.close()
