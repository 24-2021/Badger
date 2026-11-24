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
    assert init["result"]["serverInfo"]["name"] == "app-kai"
    tools = responses[1]["result"]["tools"]
    assert len(tools) == 33
    names = {tool["name"] for tool in tools}
    assert {"system_status", "emulator_start", "capture_start", "capture_poll", "apk_analyze"} <= names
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
        assert health["tools"] == 33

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
        assert init["result"]["serverInfo"]["name"] == "app-kai"
        assert init["result"]["protocolVersion"] == "2024-11-05"

        tools = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert len(tools["result"]["tools"]) == 33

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
