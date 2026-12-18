import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.automation import AutomationError, AutomationSession
from src.server_audit import build_surface, normalize_path, probe


class _ApiHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _json(self, payload, status=200, extra=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        origin = self.headers.get("Origin", "")
        extra = {"Access-Control-Allow-Origin": origin or "*", "Access-Control-Allow-Credentials": "true"} if origin else {}
        if path == "/api/users/1":
            self._json({"id": 1, "name": "alice"}, extra=extra)
            return
        if path == "/api/users/2":
            self._json({"id": 2, "name": "bob"}, extra=extra)
            return
        if path.startswith("/api/items/"):
            item = int(path.rsplit("/", 1)[-1])
            self._json({"id": item, "owner": f"user{item}", "secret": f"v{item}"}, extra=extra)
            return
        if path == "/api/error":
            self._json({"message": "java.lang.NullPointerException at com.demo.Api.handle(Api.java:42)"}, status=500)
            return
        self._json({"path": path}, status=404)

    def do_OPTIONS(self):  # noqa: N802
        self.send_response(204)
        self.send_header("Allow", "GET, POST, PUT")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_args):  # silence
        pass


@pytest.fixture()
def api_base():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ApiHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _session(tmp_path):
    return AutomationSession(analysis_dir=str(tmp_path))


def test_normalize_path_and_surface():
    records = [
        {
            "id": 1,
            "method": "GET",
            "url": "https://api.example.com/api/users/42?page=1",
            "status": 200,
            "req_headers": "Host: api.example.com\r\nAuthorization: Bearer abc\r\nContent-Type: application/json\r\n",
            "req_body": "",
            "resp_headers": "Content-Type: application/json\r\n",
            "resp_body": '{"id":42}',
        },
        {
            "id": 2,
            "method": "POST",
            "url": "https://api.example.com/api/orders",
            "status": 201,
            "req_headers": "Host: api.example.com\r\nCookie: sid=1\r\nContent-Type: application/json\r\n",
            "req_body": '{"item":3,"qty":1}',
            "resp_headers": "",
            "resp_body": "{}",
        },
    ]
    assert normalize_path("/api/users/42/orders/7f3c9a12-1111-2222-3333-444455556666") == (
        "/api/users/{id}/orders/{uuid}"
    )
    surface = build_surface(records)
    assert surface["total"] == 2
    users = next(item for item in surface["endpoints"] if item["path_template"] == "/api/users/{id}")
    assert users["sample_id"] == 1
    assert users["query_keys"] == ["page"]
    assert users["auth_headers"] == ["authorization"]
    assert any("IDOR" in hint for hint in users["hints"])
    orders = next(item for item in surface["endpoints"] if item["path"] == "/api/orders")
    assert orders["body_keys"] == ["item", "qty"]
    assert orders["auth_headers"] == ["cookie"]


def test_surface_host_filter_and_limit():
    records = [
        {"id": 1, "method": "GET", "url": "https://a.example.com/x", "status": 200, "req_headers": "", "req_body": ""},
        {"id": 2, "method": "GET", "url": "https://b.example.com/y", "status": 200, "req_headers": "", "req_body": ""},
    ]
    surface = build_surface(records, host="b.example")
    assert surface["total"] == 1
    assert surface["endpoints"][0]["host"] == "b.example.com"
    assert build_surface(records, limit=1)["endpoints"].__len__() == 1


def test_probe_finds_auth_idor_cors_and_error_leaks(api_base, tmp_path):
    session = _session(tmp_path)
    with_auth = {"Authorization": "Bearer token-1"}
    session.traffic_send("GET", f"{api_base}/api/users/1", headers=with_auth, source="proxy")
    session.traffic_send("GET", f"{api_base}/api/items/5", headers=with_auth, source="proxy")
    session.traffic_send("GET", f"{api_base}/api/error", source="proxy")
    records = session.capture.snapshot()
    result = probe(session, records, max_requests=40, timeout=5)
    kinds = {item["check"] for item in result["findings"]}
    assert {"unauth", "idor", "cors", "methods", "errors"} <= kinds
    assert result["requests"] >= 5
    assert result["summary"]["total"] == len(result["findings"])
    assert result["summary"]["high"] >= 2
    probed = [item for item in session.capture.snapshot() if item.get("source") == "mcp-probe"]
    assert probed, "probe requests must be recorded in the capture buffer"
    idor = [item for item in result["findings"] if item["check"] == "idor"]
    assert any("/api/items/6" in item["request"]["url"] for item in idor)
    assert any("/api/users/2" in item["request"]["url"] for item in idor)
    cors = next(item for item in result["findings"] if item["check"] == "cors")
    assert cors["severity"] == "high"


def test_probe_respects_budget(api_base, tmp_path):
    session = _session(tmp_path)
    for index in range(1, 5):
        session.traffic_send("GET", f"{api_base}/api/items/{index}", headers={"X-Token": "t"}, source="proxy")
    result = probe(session, session.capture.snapshot(), checks=["unauth", "idor"], max_requests=3, timeout=5)
    assert result["requests"] == 3
    assert result["truncated"] is True


def test_probe_rejects_empty_or_unknown_checks(tmp_path):
    session = _session(tmp_path)
    with pytest.raises(ValueError):
        probe(session, [], checks=["unauth"])
    record = {"id": 1, "method": "GET", "url": "http://127.0.0.1:1/x", "status": 200, "req_headers": "", "req_body": ""}
    with pytest.raises(ValueError):
        probe(session, [record], checks=["nope"])


def test_session_api_surface_and_scan_saves_findings(api_base, tmp_path):
    session = _session(tmp_path)
    session.traffic_send("GET", f"{api_base}/api/items/7", headers={"Authorization": "Bearer t"}, source="proxy")
    surface = session.api_surface(host="127.0.0.1")
    assert surface["total"] == 1
    assert surface["endpoints"][0]["path_template"] == "/api/items/{id}"
    scanned = session.api_scan(host="127.0.0.1", max_requests=10, timeout=5, package="com.demo.app")
    assert scanned["findings"]
    assert os.path.isfile(scanned["path"])
    with open(scanned["path"], encoding="utf-8") as handle:
        saved = json.load(handle)
    assert saved["package"] == "com.demo.app"
    assert saved["summary"]["total"] == len(saved["findings"])


def test_session_api_scan_requires_capture(tmp_path):
    session = _session(tmp_path)
    with pytest.raises(AutomationError):
        session.api_scan(host="api.example.com")


def test_host_filter_uses_domain_boundaries_not_substrings():
    from src.server_audit import host_matches

    records = [
        {"id": 1, "method": "GET", "url": "https://api.example.com/x", "status": 200, "req_headers": "", "req_body": ""},
        {"id": 2, "method": "GET", "url": "https://notexample.com/x", "status": 200, "req_headers": "", "req_body": ""},
        {"id": 3, "method": "GET", "url": "https://api.example.com.evil.net/x", "status": 200, "req_headers": "", "req_body": ""},
        {"id": 4, "method": "GET", "url": "https://other.test/path/example.com", "status": 200, "req_headers": "", "req_body": ""},
    ]
    surface = build_surface(records, host="example.com")
    assert {item["host"] for item in surface["endpoints"]} == {"api.example.com"}
    assert host_matches("example.com", "https://api.example.com.evil.net/x") is False
    assert host_matches("example.com", "https://other.test/example.com") is False
    assert host_matches("b.example", "https://b.example.com/x") is True


def test_api_scan_host_filter_uses_hostname(tmp_path, monkeypatch):
    import src.automation as automation

    session = _session(tmp_path)
    for url in (
        "https://api.example.com/x",
        "https://notexample.com/x",
        "https://api.example.com.evil.net/x",
    ):
        session.capture.add({"kind": "http", "source": "proxy", "method": "GET", "url": url, "status": 200})
    seen = []

    def fake_probe(_session, records, **kwargs):
        seen.extend(str(item.get("url")) for item in records)
        return {"ok": True, "findings": [], "requests": 0, "checks": []}

    monkeypatch.setattr(automation, "probe_server", fake_probe)
    session.api_scan(host="example.com")
    assert seen == ["https://api.example.com/x"]
