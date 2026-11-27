"""HTTP/HTTPS capture tests for the local MITM proxy."""

from __future__ import annotations

import json
import os
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.api_proxy import ApiProxy, CertificateAuthority, ProxyError, coerce_headers, send_http_request, subject_hash_old


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/final?from=302")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps({"path": self.path, "ok": True, "header": self.headers.get("X-Token", "")}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(length)
        body = b'{"echo":"' + data + b'"}'
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # pragma: no cover - silence test server
        pass


def _http_server() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _https_server(context: ssl.SSLContext) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _read_all(sock: socket.socket) -> bytes:
    chunks = []
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def _read_headers(sock: socket.socket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(1)
        if not chunk:
            break
        data += chunk
    return data


def test_ca_is_stable_and_matches_subject_hash(tmp_path):
    first = CertificateAuthority(str(tmp_path))
    second = CertificateAuthority(str(tmp_path))
    assert first.cert_der == second.cert_der
    assert len(subject_hash_old(first.cert_der)) == 8
    cert_path, key_path = first.leaf_for("example.com")
    assert cert_path.endswith(".pem")
    assert key_path.endswith(".key")


def test_http_proxy_captures_request_and_endpoints(tmp_path):
    server = _http_server()
    port = server.server_address[1]
    records = []
    proxy = ApiProxy(port=0, ca_dir=str(tmp_path), on_record=records.append)
    proxy.start()
    try:
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        sock.sendall(
            f"GET http://127.0.0.1:{port}/api/user?x=1 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n\r\n".encode("ascii")
        )
        response = _read_all(sock)
        sock.close()
        assert response.startswith(b"HTTP/1.1 200")
        assert b'"ok": true' in response
        assert records and records[0]["method"] == "GET"
        assert records[0]["status"] == 200
        assert records[0]["req_version"] == "HTTP/1.1"
        assert records[0]["req_target"].endswith("/api/user?x=1")
        assert records[0]["resp_reason"] == "OK"
        assert "/api/user" in records[0]["url"]
        endpoints = proxy.endpoints()
        assert endpoints[0]["endpoint"].endswith("127.0.0.1:%d/api/user" % port)
        assert endpoints[0]["query_keys"] == ["x"]
        har = proxy.to_har()
        assert len(har["log"]["entries"]) == 1
    finally:
        proxy.stop()
        server.shutdown()


def test_https_proxy_terminates_tls_and_captures_post(tmp_path):
    ca = CertificateAuthority(str(tmp_path))
    upstream = _https_server(ca.server_context("127.0.0.1"))
    port = upstream.server_address[1]
    records = []
    proxy = ApiProxy(port=0, ca_dir=str(tmp_path), on_record=records.append, verify_upstream=False)
    proxy.start()
    try:
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        sock.sendall(
            f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii")
        )
        head = _read_headers(sock)
        assert b"200 Connection Established" in head
        tls = ssl._create_unverified_context().wrap_socket(sock, server_hostname="127.0.0.1")
        tls.sendall(
            f"POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            "Content-Type: application/json\r\nContent-Length: 16\r\n\r\n"
            '{"user":"alice"}'.encode("ascii")
        )
        response = _read_all(tls)
        tls.close()
        assert response.startswith(b"HTTP/1.1 201")
        assert records and records[0]["method"] == "POST"
        assert records[0]["status"] == 201
        assert records[0]["source"] == "proxy"
        assert records[0]["req_body"] == '{"user":"alice"}'
        assert "alice" in records[0]["resp_body"]
    finally:
        proxy.stop()
        upstream.shutdown()


def test_http_upstream_proxy_forwards_absolute_form(tmp_path):
    server = _http_server()
    server_port = server.server_address[1]
    upstream_records = []
    upstream_proxy = ApiProxy(
        port=0,
        ca_dir=str(tmp_path / "upstream-ca"),
        on_record=upstream_records.append,
    )
    upstream_proxy.start()
    records = []
    proxy = ApiProxy(
        port=0,
        ca_dir=str(tmp_path / "downstream-ca"),
        on_record=records.append,
        upstream_proxy=("127.0.0.1", upstream_proxy.port),
    )
    proxy.start()
    try:
        status = proxy.status()
        assert status["upstream_proxy"]["enabled"] is True
        assert status["upstream_proxy"]["address"] == f"127.0.0.1:{upstream_proxy.port}"
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        sock.sendall(
            f"GET http://127.0.0.1:{server_port}/api/user?x=1 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{server_port}\r\n\r\n".encode("ascii")
        )
        response = _read_all(sock)
        sock.close()
        assert response.startswith(b"HTTP/1.1 200")
        assert b'"ok": true' in response
        assert records and records[0]["status"] == 200
        assert upstream_records and upstream_records[0]["status"] == 200
        assert upstream_records[0]["req_target"] == (
            f"http://127.0.0.1:{server_port}/api/user?x=1"
        )
    finally:
        proxy.stop()
        upstream_proxy.stop()
        server.shutdown()


def test_https_upstream_proxy_uses_connect_and_tls(tmp_path):
    ca = CertificateAuthority(str(tmp_path / "origin-ca"))
    origin = _https_server(ca.server_context("127.0.0.1"))
    origin_port = origin.server_address[1]
    upstream_records = []
    upstream_proxy = ApiProxy(
        port=0,
        ca_dir=str(tmp_path / "upstream-ca"),
        on_record=upstream_records.append,
        verify_upstream=False,
    )
    upstream_proxy.start()
    records = []
    proxy = ApiProxy(
        port=0,
        ca_dir=str(tmp_path / "downstream-ca"),
        on_record=records.append,
        verify_upstream=False,
        upstream_proxy=("127.0.0.1", upstream_proxy.port),
    )
    proxy.start()
    try:
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        sock.sendall(
            f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{origin_port}\r\n\r\n".encode("ascii")
        )
        head = _read_headers(sock)
        assert b"200 Connection Established" in head
        tls = ssl._create_unverified_context().wrap_socket(sock, server_hostname="127.0.0.1")
        tls.sendall(
            f"POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n"
            "Content-Type: application/json\r\nContent-Length: 16\r\n\r\n"
            '{"user":"alice"}'.encode("ascii")
        )
        response = _read_all(tls)
        tls.close()
        assert response.startswith(b"HTTP/1.1 201")
        assert records and records[0]["status"] == 201
        assert upstream_records and upstream_records[0]["status"] == 201
        assert upstream_records[0]["req_target"] == "/api/login"
        assert upstream_records[0]["source"] == "proxy"
    finally:
        proxy.stop()
        upstream_proxy.stop()
        origin.shutdown()


def test_export_har_writes_entries(tmp_path):
    proxy = ApiProxy(port=0, ca_dir=str(tmp_path))
    proxy._publish(
        {
            "method": "GET",
            "url": "https://api.example.com/v1/items?a=1",
            "status": 200,
            "ms": 12,
            "req_headers": "Accept: application/json",
            "req_body": "",
            "resp_headers": "Content-Type: application/json",
            "resp_body": '{"items":[]}',
            "time": "12:00:00",
            "started": "2026-01-01T12:00:00+00:00",
        }
    )
    path = proxy.export_har(str(tmp_path / "capture.har"))
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    assert data["log"]["entries"][0]["request"]["url"].endswith("/v1/items?a=1")
    assert data["log"]["entries"][0]["response"]["status"] == 200


def test_leaf_cache_is_scoped_to_ca_and_rotates(tmp_path):
    first = CertificateAuthority(str(tmp_path))
    first_ca = first.cert_der
    first_leaf, _ = first.leaf_for("example.com")
    assert os.path.isfile(first_leaf)

    for name in ("badger-ca.pem", "badger-ca.key", "badger-ca.cer", "leaf-shared.key"):
        os.remove(tmp_path / name)

    second = CertificateAuthority(str(tmp_path))
    assert second.cert_der != first_ca
    second_leaf, _ = second.leaf_for("example.com")
    assert second_leaf != first_leaf
    assert os.path.isfile(second_leaf)


def test_coerce_headers_accepts_raw_mapping_and_pairs():
    assert coerce_headers("X-A: 1\r\nX-B: two") == [("X-A", "1"), ("X-B", "two")]
    assert coerce_headers({"X-A": "1"}) == [("X-A", "1")]
    assert coerce_headers([{"name": "X-A", "value": "1"}, ("X-B", "2")]) == [("X-A", "1"), ("X-B", "2")]
    assert coerce_headers(None) == []


def test_send_http_request_builds_record_and_follows_redirects():
    server = _http_server()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        record = send_http_request(
            "POST",
            f"{base}/login?x=1",
            headers="X-Token: abc\r\nContent-Type: application/json",
            body='{"u":"a"}',
            source="mcp",
        )
        assert record["status"] == 201 and record["source"] == "mcp"
        assert record["method"] == "POST"
        assert record["url"].endswith("/login?x=1")
        assert "X-Token: abc" in record["req_headers"]
        assert "Content-Length: 9" in record["req_headers"]
        assert '{"u":"a"}' in record["resp_body"]
        assert not record.get("error")

        hop = send_http_request("GET", f"{base}/redirect", headers={"X-Token": "t"}, follow_redirects=True)
        assert hop["status"] == 200
        assert hop["url"].endswith("/final?from=302")
        assert hop["redirects"] == [f"{base}/redirect"]
        assert '"header": "t"' in hop["resp_body"]

        raw = send_http_request("POST", f"{base}/bin", body="AAEC", body_base64=True)
        assert raw["status"] == 201
        assert '"echo"' in raw["resp_body"] and "AAEC" not in raw["resp_body"]

        with pytest.raises(ProxyError):
            send_http_request("GET", "ftp://example.com/x")
    finally:
        server.shutdown()
