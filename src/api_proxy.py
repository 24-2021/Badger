"""Local HTTP/HTTPS interception proxy for API collection.

The proxy listens on the host, is reached from an emulator through
``adb reverse`` and a global Android proxy setting, and terminates TLS with
a per-host certificate signed by a local CA.  It intentionally speaks
HTTP/1.1 only: forcing ALPN to ``http/1.1`` on both sides keeps the parser
small and still covers OkHttp/HttpURLConnection/WebView traffic.

Nothing is written to disk until the caller exports a HAR/JSON file.  The CA
and leaf certificates are cached under ``ca_dir`` so the certificate survives
restarts and only has to be installed in the device once.
"""

from __future__ import annotations

import base64
import datetime as _dt
import gzip
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import struct
import threading
import time
import zlib
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlsplit

try:
    from . import pure_x509
except ImportError:  # direct execution / tests with src on sys.path
    import pure_x509

MAX_HEADER = 64 * 1024
MAX_BODY = 2 * 1024 * 1024
MAX_TEXT = 256 * 1024


class ProxyError(RuntimeError):
    """Raised for proxy startup/configuration failures."""


def _utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _write_key(path: str, key: pure_x509.RSAKey) -> None:
    """Write a private key that is never readable by other users.

    The file is created with mode 0600 from the start (no window where it
    exists with the default umask), and an older, looser file is tightened.
    """
    data = pure_x509.private_key_pem(key)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _host_for_cert(host: str) -> str:
    value = (host or "").strip().strip("[]")
    if not value:
        raise ProxyError("empty host")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ProxyError(f"invalid hostname: {host!r}") from exc


def subject_hash_old(cert_der: bytes) -> str:
    """Return OpenSSL/Android's ``subject_hash_old`` for a certificate."""
    return pure_x509.subject_hash_old(cert_der)


class CertificateAuthority:
    """A local CA plus cached per-host leaf certificates.

    The CA and a single shared leaf key are generated once and cached; leaf
    certificates differ only in CN/SAN.  This keeps first-use latency low
    without a native crypto dependency.
    """

    def __init__(self, directory: str):
        self.directory = os.path.abspath(directory)
        os.makedirs(self.directory, exist_ok=True)
        self.cert_path = os.path.join(self.directory, "badger-ca.pem")
        self.key_path = os.path.join(self.directory, "badger-ca.key")
        self.der_path = os.path.join(self.directory, "badger-ca.cer")
        self._cache: Dict[str, Tuple[str, str]] = {}
        self._lock = threading.Lock()
        self.cert_der: bytes = b""
        self.ca_id: str = ""
        self.key: pure_x509.RSAKey
        self.leaf_key: pure_x509.RSAKey
        self._load_or_create()
        self.ca_id = hashlib.sha256(self.cert_der).hexdigest()[:12]

    def _load_or_create(self) -> None:
        leaf_key_path = os.path.join(self.directory, "leaf-shared.key")
        if os.path.isfile(self.cert_path) and os.path.isfile(self.key_path) and os.path.isfile(leaf_key_path):
            with open(self.cert_path, "rb") as handle:
                cert_pem = handle.read()
            with open(self.key_path, "rb") as handle:
                key_pem = handle.read()
            with open(leaf_key_path, "rb") as handle:
                leaf_pem = handle.read()
            self.cert_der = _pem_to_der(cert_pem)
            self.key = _pem_to_key(key_pem)
            self.leaf_key = _pem_to_key(leaf_pem)
            if not os.path.isfile(self.der_path):
                self._write_der()
            return

        self.key = pure_x509.generate_rsa_key(2048)
        self.cert_der = pure_x509.create_ca(self.key)
        self.leaf_key = pure_x509.generate_rsa_key(2048)
        _write_key(self.key_path, self.key)
        _write_key(leaf_key_path, self.leaf_key)
        with open(self.cert_path, "wb") as handle:
            handle.write(pure_x509.certificate_pem(self.cert_der))
        self._write_der()

    def _write_der(self) -> None:
        with open(self.der_path, "wb") as handle:
            handle.write(self.cert_der)

    def leaf_for(self, host: str) -> Tuple[str, str]:
        """Create (or reuse) a PEM cert/key pair for ``host``."""
        host = _host_for_cert(host)
        with self._lock:
            cached = self._cache.get(host)
            if cached and all(os.path.isfile(path) for path in cached):
                return cached

            token = hashlib.sha256(f"{self.ca_id}:{host}".encode("utf-8")).hexdigest()[:20]
            cert_path = os.path.join(self.directory, f"leaf-{token}.pem")
            key_path = os.path.join(self.directory, "leaf-shared.key")
            if not os.path.isfile(cert_path):
                try:
                    ipaddress.ip_address(host)
                    is_ip = True
                except ValueError:
                    is_ip = False
                cert_der = pure_x509.create_leaf(
                    self.leaf_key,
                    self.key,
                    self.cert_der,
                    "Badger Local CA",
                    host,
                    is_ip,
                )
                with open(cert_path, "wb") as handle:
                    handle.write(pure_x509.certificate_pem(cert_der))
            self._cache[host] = (cert_path, key_path)
            return cert_path, key_path

    def server_context(self, host: str) -> ssl.SSLContext:
        cert_path, key_path = self.leaf_for(host)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert_path, key_path)
        try:
            context.set_alpn_protocols(["http/1.1"])
        except NotImplementedError:
            pass
        return context


def _pem_to_der(data: bytes) -> bytes:
    lines = [line.strip() for line in data.splitlines() if line and not line.startswith(b"-----")]
    return base64.b64decode(b"".join(lines))


def _pem_to_key(data: bytes) -> pure_x509.RSAKey:
    der = _pem_to_der(data)
    tag, content, _ = pure_x509._read_tlv(der, 0)
    if tag != pure_x509.TAG_SEQUENCE:
        raise ProxyError("invalid RSA private key")
    values = []
    offset = 0
    while offset < len(content):
        tag, value, offset = pure_x509._read_tlv(content, offset)
        if tag == pure_x509.TAG_INTEGER:
            values.append(int.from_bytes(value, "big"))
    if len(values) < 6:
        raise ProxyError("invalid RSA private key")
    n, e, d, p, q = values[1], values[2], values[3], values[4], values[5]
    return pure_x509.RSAKey(n=n, e=e, d=d, p=p, q=q)


def _split_authority(value: str, default_port: int) -> Tuple[str, int]:
    value = value.strip()
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise ProxyError(f"invalid authority: {value}")
        host = value[1:end]
        rest = value[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if value.count(":") == 1:
        host, raw_port = value.rsplit(":", 1)
        if raw_port.isdigit():
            return host, int(raw_port)
    if value.count(":") > 1:
        return value, default_port
    return value, default_port


def _header_value(headers: Sequence[Tuple[str, str]], name: str) -> str:
    lname = name.lower()
    for key, value in headers:
        if key.lower() == lname:
            return value
    return ""


def _authority(host: str, port: int, scheme: str) -> str:
    """Format an HTTP authority, omitting the default port."""
    value = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default = 443 if scheme == "https" else 80
    return value if port == default else f"{value}:{port}"


def _connect_authority(host: str, port: int) -> str:
    value = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{value}:{port}"


def _header_text(headers: Sequence[Tuple[str, str]]) -> str:
    return "\r\n".join(f"{key}: {value}" for key, value in headers)


def _read_exact(stream, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(min(remaining, 65536))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_chunked(stream) -> bytes:
    chunks = []
    while True:
        line = stream.readline(MAX_HEADER)
        if not line:
            break
        raw_size = line.split(b";", 1)[0].strip()
        try:
            size = int(raw_size, 16)
        except ValueError:
            break
        if size == 0:
            while True:
                trailer = stream.readline(MAX_HEADER)
                if trailer in (b"\r\n", b"\n", b""):
                    break
            break
        data = _read_exact(stream, size)
        chunks.append(data)
        stream.read(2)
    return b"".join(chunks)


def _decode_body(raw: bytes, headers: Sequence[Tuple[str, str]], limit: int = MAX_TEXT) -> str:
    if not raw:
        return ""
    encoding = _header_value(headers, "content-encoding").lower()
    data = raw
    try:
        if "gzip" in encoding:
            data = gzip.decompress(raw)
        elif "deflate" in encoding:
            data = zlib.decompress(raw)
    except Exception:
        data = raw
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = data.decode("latin-1")
        except UnicodeDecodeError:
            text = ""
    if text:
        if len(text) > limit:
            text = text[:limit] + f"\n...[truncated {len(text) - limit} chars]"
        return text
    return f"<binary {len(data)} bytes>"


def _safe_text(value: str, limit: int = MAX_TEXT) -> str:
    if len(value) > limit:
        return value[:limit] + f"\n...[truncated {len(value) - limit} chars]"
    return value


@dataclass
class _Request:
    method: str
    target: str
    version: str
    headers: List[Tuple[str, str]]
    body: bytes


class ApiProxy:
    """Threaded HTTP/1.1 MITM proxy with a bounded in-memory record list."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8899,
        ca_dir: Optional[str] = None,
        max_records: int = 5000,
        on_record: Optional[Callable[[dict], None]] = None,
        verify_upstream: bool = True,
        upstream_proxy: Optional[Tuple[str, int]] = None,
    ):
        if ca_dir is None:
            ca_dir = os.path.join(os.getcwd(), "analysis", "proxy")
        self.host = host
        self.port = int(port)
        self.max_records = max(1, int(max_records))
        self.ca = CertificateAuthority(ca_dir)
        self._on_record = on_record
        self.verify_upstream = bool(verify_upstream)
        self.upstream_proxy: Optional[Tuple[str, int]] = None
        if upstream_proxy is not None:
            try:
                upstream_host, upstream_port_raw = upstream_proxy
            except (TypeError, ValueError) as exc:
                raise ProxyError("upstream proxy must be a (host, port) pair") from exc
            upstream_host = str(upstream_host).strip()
            if upstream_host.startswith("[") and upstream_host.endswith("]"):
                upstream_host = upstream_host[1:-1]
            try:
                upstream_port = int(upstream_port_raw)
            except (TypeError, ValueError) as exc:
                raise ProxyError("upstream proxy port must be a number") from exc
            if not upstream_host:
                raise ProxyError("upstream proxy host is empty")
            if not 1 <= upstream_port <= 65535:
                raise ProxyError("upstream proxy port must be between 1 and 65535")
            self.upstream_proxy = (upstream_host, upstream_port)
        self._records: List[dict] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._listener: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._clients = set()
        self._clients_lock = threading.Lock()
        self._started_at = 0.0
        self._count = 0

    # ── lifecycle ────────────────────────────────────────────────────

    @property
    def running(self) -> bool:
        return self._listener is not None and not self._stop.is_set()

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    def start(self) -> dict:
        if self.running:
            return self.status()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.host, self.port))
            listener.listen(128)
        except OSError as exc:
            listener.close()
            raise ProxyError(f"cannot listen on {self.host}:{self.port}: {exc}") from exc
        self._listener = listener
        self.port = int(listener.getsockname()[1])
        self._stop.clear()
        self._started_at = time.time()
        self._thread = threading.Thread(target=self._accept_loop, name="badger-proxy", daemon=True)
        self._thread.start()
        return self.status()

    def stop(self) -> dict:
        self._stop.set()
        listener = self._listener
        self._listener = None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        with self._clients_lock:
            clients = list(self._clients)
            self._clients.clear()
        for client in clients:
            try:
                client.close()
            except OSError:
                pass
        thread = self._thread
        self._thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        return self.status()

    def status(self) -> dict:
        with self._lock:
            total = len(self._records)
            last = self._records[-1] if self._records else None
        upstream = self.upstream_proxy
        return {
            "running": self.running,
            "address": self.address,
            "ca_cert": self.ca.cert_path,
            "ca_der": self.ca.der_path,
            "ca_hash": subject_hash_old(self.ca.cert_der),
            "records": total,
            "last": last,
            "started_at": self._started_at,
            "upstream_proxy": {
                "enabled": upstream is not None,
                "host": upstream[0] if upstream else "",
                "port": upstream[1] if upstream else 0,
                "address": _connect_authority(upstream[0], upstream[1]) if upstream else "",
            },
        }

    # ── records ──────────────────────────────────────────────────────

    def records(self) -> List[dict]:
        with self._lock:
            return [dict(item) for item in self._records]

    def clear(self) -> None:
        with self._lock:
            self._records.clear()

    def remember(self, record: dict) -> dict:
        """Keep an externally sent request (e.g. from MCP) without re-emitting it."""
        stored = dict(record)
        with self._lock:
            self._records.append(stored)
            if len(self._records) > self.max_records:
                del self._records[: len(self._records) - self.max_records]
        return dict(stored)

    def _publish(self, record: dict) -> None:
        with self._lock:
            self._records.append(record)
            if len(self._records) > self.max_records:
                del self._records[: len(self._records) - self.max_records]
        if self._on_record is not None:
            try:
                self._on_record(record)
            except Exception:
                pass

    def endpoints(self) -> List[dict]:
        """Group records by method + scheme://host/path, with query metadata."""
        grouped: Dict[str, dict] = {}
        with self._lock:
            records = [dict(item) for item in self._records]
        for rec in records:
            parsed = urlsplit(str(rec.get("url", "")))
            key = f"{rec.get('method', 'GET')} {parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
            entry = grouped.get(key)
            if entry is None:
                entry = {
                    "endpoint": key,
                    "method": rec.get("method", "GET"),
                    "scheme": parsed.scheme,
                    "host": parsed.netloc,
                    "path": parsed.path or "/",
                    "query_keys": sorted({part.split("=", 1)[0] for part in parsed.query.split("&") if part}),
                    "count": 0,
                    "statuses": [],
                    "sample_url": rec.get("url", ""),
                    "sample_body": rec.get("req_body", ""),
                    "last_seen": rec.get("time", ""),
                }
                grouped[key] = entry
            entry["count"] += 1
            status = rec.get("status")
            if status not in entry["statuses"]:
                entry["statuses"].append(status)
            entry["sample_url"] = rec.get("url", entry["sample_url"])
            entry["last_seen"] = rec.get("time", entry["last_seen"])
        return sorted(grouped.values(), key=lambda item: (item["host"], item["path"], item["method"]))

    def to_har(self, records: Optional[Sequence[dict]] = None) -> dict:
        items = list(records) if records is not None else self.records()
        entries = []
        for rec in items:
            request = {
                "method": rec.get("method", "GET"),
                "url": rec.get("url", ""),
                "httpVersion": "HTTP/1.1",
                "headers": _parse_header_text(rec.get("req_headers", "")),
                "queryString": _query_pairs(rec.get("url", "")),
                "cookies": [],
                "headersSize": -1,
                "bodySize": len(str(rec.get("req_body", "")).encode("utf-8")),
            }
            body = str(rec.get("req_body", ""))
            if body:
                request["postData"] = {"mimeType": _header_from_text(rec.get("req_headers", ""), "content-type"), "text": body}
            response = {
                "status": int(rec.get("status") or 0),
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "headers": _parse_header_text(rec.get("resp_headers", "")),
                "cookies": [],
                "content": {
                    "size": len(str(rec.get("resp_body", "")).encode("utf-8")),
                    "mimeType": _header_from_text(rec.get("resp_headers", ""), "content-type"),
                    "text": str(rec.get("resp_body", "")),
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": -1,
            }
            entries.append(
                {
                    "startedDateTime": rec.get("started", _dt.datetime.now(_dt.timezone.utc).isoformat()),
                    "time": int(rec.get("ms") or 0),
                    "request": request,
                    "response": response,
                    "cache": {},
                    "timings": {"send": 0, "wait": int(rec.get("ms") or 0), "receive": 0},
                    "serverIPAddress": "",
                    "connection": str(rec.get("host", "")),
                    "comment": rec.get("error", ""),
                }
            )
        return {
            "log": {
                "version": "1.2",
                "creator": {"name": "Badger", "version": "1.2"},
                "pages": [],
                "entries": entries,
            }
        }

    def export_har(self, path: str, records: Optional[Sequence[dict]] = None) -> str:
        target = os.path.abspath(path)
        os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            json.dump(self.to_har(records), handle, ensure_ascii=False, indent=2)
        return target

    # ── accept / tunnels ─────────────────────────────────────────────

    def _accept_loop(self) -> None:
        listener = self._listener
        while not self._stop.is_set() and listener is not None:
            try:
                client, _addr = listener.accept()
            except OSError:
                break
            with self._clients_lock:
                self._clients.add(client)
            thread = threading.Thread(target=self._handle_client, args=(client,), daemon=True)
            thread.start()

    def _handle_client(self, client: socket.socket) -> None:
        client.settimeout(30.0)
        try:
            stream = client.makefile("rb")
            line = stream.readline(MAX_HEADER)
            if not line:
                return
            try:
                method, target, version = line.decode("latin-1").strip().split(" ", 2)
            except ValueError:
                return
            if method.upper() == "CONNECT":
                self._handle_connect(client, target)
                return
            self._handle_plain(client, stream, method, target, version)
        except (OSError, ssl.SSLError, ProxyError, ValueError):
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            with self._clients_lock:
                self._clients.discard(client)

    def _handle_connect(self, client: socket.socket, target: str) -> None:
        host, port = _split_authority(target, 443)
        client.sendall(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Badger\r\n\r\n")
        try:
            context = self.ca.server_context(host)
            tls = context.wrap_socket(client, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            self._publish(
                _record_error(
                    "CONNECT",
                    f"https://{host}:{port}/",
                    host,
                    port,
                    "TLS handshake with client failed: " + str(exc),
                    req_target=target,
                )
            )
            return
        tls.settimeout(30.0)
        try:
            stream = tls.makefile("rb")
            request = self._read_request(stream)
            if request is not None:
                self._serve(tls, request, "https", host, port)
        except (OSError, ssl.SSLError, ProxyError, ValueError) as exc:
            self._publish(
                _record_error(
                    "CONNECT",
                    f"https://{host}:{port}/",
                    host,
                    port,
                    str(exc),
                    req_target=target,
                )
            )
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def _handle_plain(
        self, client: socket.socket, stream, method: str, target: str, version: str
    ) -> None:
        request = self._read_request(stream, first=(method, target, version))
        if request is None:
            return
        if not request.target.lower().startswith(("http://", "https://")):
            self._send_simple(client, 400, "Bad Request", b"absolute URL required")
            return
        parsed = urlsplit(request.target)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not host:
            self._send_simple(client, 400, "Bad Request", b"invalid URL")
            return
        self._serve(client, request, parsed.scheme, host, port)

    # ── HTTP/1.1 parsing ─────────────────────────────────────────────

    def _read_request(self, stream, first: Optional[Tuple[str, str, str]] = None) -> Optional[_Request]:
        if first is None:
            line = stream.readline(MAX_HEADER)
            if not line:
                return None
            try:
                method, target, version = line.decode("latin-1").strip().split(" ", 2)
            except ValueError:
                return None
        else:
            method, target, version = first
        headers: List[Tuple[str, str]] = []
        while True:
            line = stream.readline(MAX_HEADER)
            if line in (b"\r\n", b"\n", b""):
                break
            if b":" not in line:
                continue
            key, value = line.split(b":", 1)
            headers.append((key.decode("latin-1").strip(), value.decode("latin-1").strip()))
        body = self._read_body(stream, headers)
        return _Request(method.upper(), target, version, headers, body)

    @staticmethod
    def _read_body(stream, headers: Sequence[Tuple[str, str]]) -> bytes:
        transfer = _header_value(headers, "transfer-encoding").lower()
        if "chunked" in transfer:
            return _read_chunked(stream)
        raw_length = _header_value(headers, "content-length")
        if raw_length:
            try:
                length = int(raw_length)
            except ValueError:
                return b""
            if 0 < length <= MAX_BODY * 8:
                return _read_exact(stream, length)
        return b""

    def _serve(
        self,
        client: socket.socket,
        request: _Request,
        scheme: str,
        host: str,
        port: int,
    ) -> None:
        started = time.monotonic()
        started_iso = _utcnow().isoformat()
        host = _host_for_cert(host)
        target = request.target
        if target.lower().startswith(("http://", "https://")):
            parsed = urlsplit(target)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            scheme = parsed.scheme or scheme
        else:
            path = target if target.startswith("/") else "/" + target
        authority = _authority(host, port, scheme)
        url = f"{scheme}://{authority}{path}"

        upstream: Optional[socket.socket] = None
        try:
            upstream = self._open_upstream(host, port, scheme)
            upstream.settimeout(30.0)
            # A plain HTTP request sent through an upstream proxy uses
            # absolute-form; HTTPS is tunneled with CONNECT first and then
            # uses origin-form, exactly like a browser-to-proxy exchange.
            request_target = url if self.upstream_proxy and scheme == "http" else path
            self._forward_request(upstream, request, authority, request_target)
            status, reason, headers, body = self._read_response(upstream.makefile("rb"), request.method)
            self._send_response(client, status, reason, headers, body)
            elapsed = int((time.monotonic() - started) * 1000)
            self._publish(
                {
                    "kind": "http",
                    "type": "http",
                    "source": "proxy",
                    "time": _dt.datetime.now().strftime("%H:%M:%S"),
                    "started": started_iso,
                    "method": request.method,
                    "url": url,
                    "scheme": scheme,
                    "host": host,
                    "status": status,
                    "ms": elapsed,
                    "req_version": request.version,
                    "req_target": request.target,
                    "req_headers": _safe_text(_header_text(request.headers), 16384),
                    "req_body": _decode_body(request.body, request.headers, 65536),
                    "resp_version": "HTTP/1.1",
                    "resp_reason": reason,
                    "resp_headers": _safe_text(_header_text(headers), 16384),
                    "resp_body": _decode_body(body, headers, 131072),
                }
            )
        except (OSError, ssl.SSLError, ProxyError, ValueError) as exc:
            self._publish(
                _record_error(
                    request.method,
                    url,
                    host,
                    port,
                    str(exc),
                    req_headers=_header_text(request.headers),
                    req_body=_decode_body(request.body, request.headers, 65536),
                    req_version=request.version,
                    req_target=request.target,
                )
            )
            try:
                self._send_simple(client, 502, "Bad Gateway", str(exc).encode("utf-8", "replace"))
            except OSError:
                pass
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def _open_upstream(self, host: str, port: int, scheme: str) -> socket.socket:
        """Open a connection to the origin or to the configured HTTP proxy.

        For HTTPS through an upstream proxy the TCP stream is first tunneled
        with ``CONNECT`` and then wrapped in TLS.  Burp/Yakit normally terminate
        that TLS with their own CA, so certificate verification is disabled for
        this leg only; the client-facing leg still uses Badger's CA.
        """
        if self.upstream_proxy is None:
            sock = socket.create_connection((host, port), timeout=30.0)
            if scheme == "https":
                return self._wrap_tls(sock, host, self.verify_upstream)
            return sock

        proxy_host, proxy_port = self.upstream_proxy
        sock = socket.create_connection((proxy_host, proxy_port), timeout=30.0)
        if scheme != "https":
            return sock

        authority = _connect_authority(host, port)
        connect = (
            f"CONNECT {authority} HTTP/1.1\r\n"
            f"Host: {authority}\r\n"
            "Proxy-Connection: keep-alive\r\n"
            "\r\n"
        ).encode("latin-1")
        try:
            sock.sendall(connect)
            status, reason = self._read_connect_response(sock)
            if status != 200:
                raise ProxyError(
                    f"upstream proxy CONNECT {authority} failed: {status} {reason}".strip()
                )
            return self._wrap_tls(sock, host, verify=False)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

    @staticmethod
    def _wrap_tls(sock: socket.socket, host: str, verify: bool) -> ssl.SSLSocket:
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            context.set_alpn_protocols(["http/1.1"])
        except NotImplementedError:
            pass
        try:
            return context.wrap_socket(sock, server_hostname=host)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

    @staticmethod
    def _read_connect_response(sock: socket.socket) -> Tuple[int, str]:
        """Read a proxy's CONNECT response without consuming tunneled bytes."""
        data = bytearray()
        while not data.endswith(b"\r\n\r\n"):
            chunk = sock.recv(1)
            if not chunk:
                raise ProxyError("upstream proxy closed during CONNECT")
            data.extend(chunk)
            if len(data) > MAX_HEADER:
                raise ProxyError("upstream proxy CONNECT response headers too large")
        text = bytes(data).decode("latin-1")
        parts = text.split("\r\n", 1)[0].split(" ", 2)
        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            raise ProxyError(f"invalid upstream CONNECT status line: {parts[0][:80]!r}")
        try:
            status = int(parts[1])
        except ValueError as exc:
            raise ProxyError(f"invalid upstream CONNECT status: {parts[1]!r}") from exc
        reason = parts[2].strip() if len(parts) > 2 else ""
        return status, reason

    @staticmethod
    def _forward_request(
        upstream: socket.socket,
        request: _Request,
        host_header: str,
        request_target: str,
    ) -> None:
        blocked = {"proxy-connection", "proxy-authorization", "transfer-encoding", "content-length"}
        headers = [
            (key, value)
            for key, value in request.headers
            if key.lower() not in blocked
        ]
        if not any(key.lower() == "host" for key, _ in headers):
            headers.append(("Host", host_header))
        headers.append(("Content-Length", str(len(request.body))))
        headers.append(("Connection", "close"))
        raw = f"{request.method} {request_target} HTTP/1.1\r\n".encode("latin-1")
        raw += b"".join(f"{key}: {value}\r\n".encode("latin-1") for key, value in headers)
        raw += b"\r\n" + request.body
        upstream.sendall(raw)

    @staticmethod
    def _read_response(stream, method: str) -> Tuple[int, str, List[Tuple[str, str]], bytes]:
        while True:
            line = stream.readline(MAX_HEADER)
            if not line:
                raise ProxyError("upstream closed before response")
            text = line.decode("latin-1").strip()
            parts = text.split(" ", 2)
            if len(parts) < 2 or not parts[0].startswith("HTTP/"):
                raise ProxyError(f"invalid upstream status line: {text[:80]}")
            status = int(parts[1])
            reason = parts[2] if len(parts) > 2 else ""
            headers: List[Tuple[str, str]] = []
            while True:
                header_line = stream.readline(MAX_HEADER)
                if header_line in (b"\r\n", b"\n", b""):
                    break
                if b":" in header_line:
                    key, value = header_line.split(b":", 1)
                    headers.append((key.decode("latin-1").strip(), value.decode("latin-1").strip()))
            if status == 100:
                continue
            break

        if method.upper() == "HEAD" or status in (204, 304) or 100 <= status < 200:
            body = b""
        else:
            transfer = _header_value(headers, "transfer-encoding").lower()
            if "chunked" in transfer:
                body = _read_chunked(stream)
            else:
                raw_length = _header_value(headers, "content-length")
                if raw_length:
                    try:
                        body = _read_exact(stream, int(raw_length))
                    except ValueError:
                        body = b""
                else:
                    body = stream.read()
        return status, reason, headers, body

    @staticmethod
    def _send_response(
        client: socket.socket,
        status: int,
        reason: str,
        headers: Sequence[Tuple[str, str]],
        body: bytes,
    ) -> None:
        blocked = {"transfer-encoding", "content-length", "connection"}
        lines = [f"HTTP/1.1 {status} {reason}\r\n".encode("latin-1")]
        for key, value in headers:
            if key.lower() not in blocked:
                lines.append(f"{key}: {value}\r\n".encode("latin-1"))
        lines.append(f"Content-Length: {len(body)}\r\n".encode("latin-1"))
        lines.append(b"Connection: close\r\n\r\n")
        client.sendall(b"".join(lines) + body)

    @staticmethod
    def _send_simple(client: socket.socket, status: int, reason: str, body: bytes) -> None:
        payload = (
            f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1") + body
        client.sendall(payload)


def _record_error(
    method: str,
    url: str,
    host: str,
    port: int,
    error: str,
    req_headers: str = "",
    req_body: str = "",
    req_version: str = "HTTP/1.1",
    req_target: str = "",
    source: str = "proxy",
) -> dict:
    parsed = urlsplit(url)
    return {
        "kind": "http",
        "type": "http",
        "source": source,
        "time": _dt.datetime.now().strftime("%H:%M:%S"),
        "started": _utcnow().isoformat(),
        "method": method,
        "url": url,
        "scheme": parsed.scheme,
        "host": host,
        "status": 0,
        "ms": 0,
        "req_version": req_version,
        "req_target": req_target,
        "req_headers": req_headers,
        "req_body": req_body,
        "resp_version": "HTTP/1.1",
        "resp_reason": "",
        "resp_headers": "",
        "resp_body": "",
        "error": error,
    }


def read_http_response(stream, method: str) -> Tuple[int, str, List[Tuple[str, str]], bytes]:
    """Read exactly one HTTP/1.1 response from a socket file object."""
    return ApiProxy._read_response(stream, method)


def _header_text(headers: Sequence[Tuple[str, str]]) -> str:
    return "".join(f"{key}: {value}\r\n" for key, value in headers)


def coerce_headers(headers) -> List[Tuple[str, str]]:
    """Normalise header input from MCP clients into ordered (name, value) pairs.

    Accepts a raw ``Name: value`` block, a mapping, or a list of dicts/pairs.
    """
    if not headers:
        return []
    if isinstance(headers, str):
        pairs: List[Tuple[str, str]] = []
        for line in headers.replace("\r\n", "\n").split("\n"):
            line = line.strip()
            if not line or ":" not in line:
                continue
            key, value = line.split(":", 1)
            if key.strip():
                pairs.append((key.strip(), value.strip()))
        return pairs
    if isinstance(headers, dict):
        return [(str(key).strip(), str(value)) for key, value in headers.items() if str(key).strip()]
    pairs = []
    for item in headers:
        if isinstance(item, dict):
            name = item.get("name") or item.get("key") or ""
            if str(name).strip():
                pairs.append((str(name).strip(), str(item.get("value", ""))))
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            pairs.append((str(item[0]).strip(), str(item[1])))
        elif isinstance(item, str) and ":" in item:
            key, value = item.split(":", 1)
            if key.strip():
                pairs.append((key.strip(), value.strip()))
    return pairs


def _parse_header_text(text: str) -> List[dict]:
    headers = []
    for line in str(text or "").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers.append({"name": key.strip(), "value": value.strip()})
    return headers


def _header_from_text(text: str, name: str) -> str:
    for line in str(text or "").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            if key.strip().lower() == name.lower():
                return value.strip()
    return ""


def _query_pairs(url: str) -> List[dict]:
    query = urlsplit(str(url or "")).query
    pairs = []
    for part in query.split("&"):
        if not part:
            continue
        key, _, value = part.partition("=")
        pairs.append({"name": key, "value": value})
    return pairs


def send_http_request(
    method: str,
    url: str,
    headers=None,
    body: str = "",
    body_base64: bool = False,
    timeout: float = 30.0,
    verify_tls: bool = False,
    follow_redirects: bool = False,
    max_redirects: int = 5,
    source: str = "mcp",
) -> dict:
    """Send one raw HTTP/1.1 request from the host and return a capture-shaped record.

    Used by the MCP tools so an AI can trigger, replay and mutate requests
    without going through the device.  The returned dict matches proxy records,
    hence the GUI table and ``capture_poll`` accept it unchanged.
    """
    verb = str(method or "GET").strip().upper()
    target_url = str(url or "").strip()
    parsed = urlsplit(target_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise ProxyError("URL 必须是 http://host/... 或 https://host/... 形式")
    if body_base64:
        try:
            payload = base64.b64decode(str(body or ""), validate=False)
        except (ValueError, TypeError) as exc:
            raise ProxyError(f"body 不是合法 Base64: {exc}") from exc
    else:
        payload = str(body or "").encode("utf-8")

    base_pairs = coerce_headers(headers)
    timeout = max(1.0, min(float(timeout or 30.0), 300.0))
    started = _utcnow().isoformat()
    started_clock = time.monotonic()
    hops: List[str] = []
    current = target_url
    method_now = verb
    payload_now = payload

    for _hop in range(max(0, int(max_redirects)) + 1 if follow_redirects else 1):
        parsed = urlsplit(current)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            raise ProxyError(f"重定向目标不合法: {current}")
        host = parsed.hostname
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        authority = _authority(host, port, scheme)

        pairs = [
            (key, value)
            for key, value in base_pairs
            if key.lower() not in {"content-length", "transfer-encoding", "connection"}
        ]
        if not any(key.lower() == "host" for key, _ in pairs):
            pairs.insert(0, ("Host", authority))
        if payload_now or method_now in ("POST", "PUT", "PATCH"):
            pairs.append(("Content-Length", str(len(payload_now))))
        pairs.append(("Connection", "close"))

        head = f"{method_now} {path} HTTP/1.1\r\n".encode("latin-1")
        head += b"".join(f"{key}: {value}\r\n".encode("latin-1") for key, value in pairs)
        head += b"\r\n"

        try:
            sock = socket.create_connection((host, port), timeout=timeout)
        except OSError as exc:
            return _record_error(
                method_now,
                current,
                host,
                port,
                f"{type(exc).__name__}: {exc}",
                req_headers=_header_text(pairs),
                req_body=_decode_body(payload_now, pairs, 65536),
                req_target=path,
                source=source,
            )
        try:
            sock.settimeout(timeout)
            if scheme == "https":
                context = ssl.create_default_context()
                if not verify_tls:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(sock, server_hostname=host)
            sock.sendall(head + payload_now)
            status, reason, resp_headers, resp_body = read_http_response(
                sock.makefile("rb"), method_now
            )
        except (OSError, ssl.SSLError, ProxyError, ValueError) as exc:
            return _record_error(
                method_now,
                current,
                host,
                port,
                f"{type(exc).__name__}: {exc}",
                req_headers=_header_text(pairs),
                req_body=_decode_body(payload_now, pairs, 65536),
                req_target=path,
                source=source,
            )
        finally:
            try:
                sock.close()
            except OSError:
                pass

        if follow_redirects and status in (301, 302, 303, 307, 308):
            location = _header_value(resp_headers, "location")
            if location:
                hops.append(current)
                current = urljoin(current, location)
                if status == 303 or (status in (301, 302) and method_now == "POST"):
                    method_now = "GET"
                    payload_now = b""
                continue
        break

    elapsed = int((time.monotonic() - started_clock) * 1000)
    record = {
        "kind": "http",
        "type": "http",
        "source": source,
        "time": _dt.datetime.now().strftime("%H:%M:%S"),
        "started": started,
        "method": method_now,
        "url": current,
        "scheme": scheme,
        "host": urlsplit(current).hostname or "",
        "status": status,
        "ms": elapsed,
        "req_version": "HTTP/1.1",
        "req_target": path,
        "req_headers": _header_text(pairs),
        "req_body": _decode_body(payload_now, pairs, 65536),
        "resp_version": "HTTP/1.1",
        "resp_reason": reason,
        "resp_headers": _safe_text(_header_text(resp_headers), 16384),
        "resp_body": _decode_body(resp_body, resp_headers, 131072),
    }
    if hops:
        record["redirects"] = hops
    return record
