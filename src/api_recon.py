"""Web/API inventory for authorized Android app assessments.

Two data sources are merged:

* **Static** — URL/path/JS literals in a jadx source tree.  This finds API
  hosts and WebView assets even before the app has sent any request.
* **Runtime** — HTTP records captured by the MITM proxy or Frida.  Response
  bodies whose content type is JavaScript are audited in place; referenced
  scripts can be fetched from an already-captured host.

Nothing here executes JavaScript, scans a host that did not appear in the
capture, or turns ``api_scan`` on.  Active probing remains an explicit caller
decision.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from .server_audit import build_surface, normalize_path

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 40 * 1024 * 1024
MAX_FILES = 5000
MAX_ASSETS = 600
MAX_JS = 60
MAX_ENDPOINTS = 400
MAX_FINDINGS = 200
MAX_JS_TEXT = 2 * 1024 * 1024

SOURCE_EXTENSIONS = {
    ".java", ".kt", ".smali", ".xml", ".json", ".txt", ".properties",
    ".yml", ".yaml", ".html", ".htm", ".js", ".mjs", ".map", ".cfg",
    ".ini", ".conf", ".md",
}
JS_EXTENSIONS = {".js", ".mjs"}
HTML_EXTENSIONS = {".html", ".htm"}

# Library/schema hosts that produce noise in every APK.
_NOISE_HOSTS = {
    "schemas.android.com", "www.w3.org", "w3.org", "ns.adobe.com",
    "xmlpull.org", "xml.org", "www.xml.org", "json-schema.org", "json.org",
    "www.json.org", "localhost", "127.0.0.1", "0.0.0.0",
    "developer.android.com", "play.google.com", "apache.org",
    "www.apache.org", "opensource.org", "www.opensource.org",
    "creativecommons.org", "mozilla.org", "www.mozilla.org", "purl.org",
    "ietf.org", "www.ietf.org", "unicode.org", "www.unicode.org",
    "kotlinlang.org", "github.com", "goo.gl", "schemas.xmlsoap.org",
    "xmlns.com", "xmlns.jcp.org", "java.sun.com", "docs.oracle.com",
}
_NOISE_SUFFIXES = (".w3.org", ".apache.org", ".github.io")
_STATIC_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css",
    ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".webm", ".map",
)
_API_HINT = re.compile(
    r"(?:^|/)(?:api|apis|v\d+|rest|graphql|openapi|oauth|auth|login|"
    r"user|users|account|order|orders|pay|upload|message|search)(?:/|$)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"""https?://[^\s"'<>\\`]+""", re.IGNORECASE)
_QUOTED_PATH_RE = re.compile(r"""["']((?:/[A-Za-z0-9_~{}.$:+-]+){1,10}/?)["']""")
_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE
)
_FORM_ACTION_RE = re.compile(
    r"""<form\b[^>]*\baction\s*=\s*["']([^"']+)["']""", re.IGNORECASE
)
_HREF_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_JS_CALL_RE = re.compile(
    r"""(?i)\b(fetch|axios(?:\.(get|post|put|patch|delete))?|request|ajax)\s*\(\s*["']([^"']+)["']"""
)
_XHR_OPEN_RE = re.compile(
    r"""\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_SOURCE_MAP_RE = re.compile(r"""(?im)(?://[#@]\s*sourceMappingURL=|sourceMappingURL=)([^\s'"]+)""")

_SECRET_RULES: Tuple[Tuple[str, str, re.Pattern], ...] = (
    ("private_key", "critical", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", "high", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("aws_access_key", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", "high", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_token", "critical", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", "high", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("stripe_key", "high", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}")),
    ("bearer", "high", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{20,}={0,2})")),
    ("basic_auth", "high", re.compile(r"(?i)\bAuthorization\b[\"']?\s*[:=]\s*[\"']?Basic\s+([A-Za-z0-9+/]{12,}={0,2})")),
    ("api_key_assignment", "high", re.compile(
        r"(?i)(?:api[_-]?key|access[_-]?key|client[_-]?secret|app[_-]?secret|"
        r"secret[_-]?key|private[_-]?key|token)\s*[:=]\s*[\"']([^\"'\n]{8,120})[\"']"
    )),
    ("password_assignment", "high", re.compile(
        r"(?i)(?:password|passwd|pwd)\s*[:=]\s*[\"']([^\"'\n]{6,120})[\"']"
    )),
    ("firebase_url", "medium", re.compile(r"https://[a-z0-9-]+\.firebaseio\.com", re.IGNORECASE)),
)
_PLACEHOLDER = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|-{3,}|changeme|change[_-]?me|placeholder|"
    r"example|sample|dummy|testing|none|null|nil|true|false|undefined|todo)$"
)
_NON_SECRET = {
    "authorization", "bearer", "token", "password", "passwd", "secret",
    "apikey", "api_key", "access_token", "refresh_token", "content-type",
    "x-auth-token", "cookie", "set-cookie",
}

_SINK_RULES: Tuple[Tuple[str, str, re.Pattern], ...] = (
    ("innerHTML", "DOM XSS", re.compile(r"\.innerHTML\s*=")),
    ("outerHTML", "DOM XSS", re.compile(r"\.outerHTML\s*=")),
    ("document.write", "DOM XSS", re.compile(r"document\.write\s*\(")),
    ("eval", "代码执行", re.compile(r"(?<![\w.])eval\s*\(")),
    ("Function", "代码执行", re.compile(r"(?<![\w.])Function\s*\(")),
    ("postMessage", "跨窗口消息", re.compile(r"\.postMessage\s*\(")),
    ("localStorage", "客户端存储", re.compile(r"\blocalStorage\s*[.\[]")),
    ("sessionStorage", "客户端存储", re.compile(r"\bsessionStorage\s*[.\[]")),
    ("document.cookie", "Cookie 访问", re.compile(r"document\.cookie")),
    ("window.open", "窗口导航", re.compile(r"window\.open\s*\(")),
    ("location.assign", "窗口导航", re.compile(r"location\.(?:assign|replace)\s*\(")),
    ("dangerouslySetInnerHTML", "DOM XSS", re.compile(r"dangerouslySetInnerHTML")),
    ("bypassSecurityTrust", "DOM XSS", re.compile(r"bypassSecurityTrust")),
    ("v-html", "DOM XSS", re.compile(r"\bv-html\b")),
)


def _header_pairs(headers: Any) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    if isinstance(headers, dict):
        for name, value in headers.items():
            pairs.append((str(name), str(value)))
        return pairs
    for line in str(headers or "").replace("\r\n", "\n").split("\n"):
        if ":" in line:
            name, value = line.split(":", 1)
            if name.strip():
                pairs.append((name.strip(), value.strip()))
    return pairs


def _header_value(headers: Any, name: str) -> str:
    wanted = name.lower()
    for key, value in _header_pairs(headers):
        if key.lower() == wanted:
            return value
    return ""


def _body(record: dict) -> str:
    return str(record.get("resp_body", "") or record.get("response_body", "") or "")


def _request_headers(record: dict) -> Any:
    return record.get("req_headers", record.get("request_headers", ""))


def _noise_host(host: str) -> bool:
    host = host.lower().split(":", 1)[0]
    return host in _NOISE_HOSTS or host.endswith(_NOISE_SUFFIXES)


def _clean_url(value: str) -> str:
    value = str(value or "").strip().replace("\\/", "/")
    value = value.replace("&amp;", "&").strip("'\"")
    value = value.rstrip(".,;:)]}")
    if value.startswith("//"):
        value = "https:" + value
    try:
        parsed = urlsplit(value)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return ""
    if _noise_host(parsed.hostname or ""):
        return ""
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, path, parsed.query, ""))


def _is_static(value: str) -> bool:
    try:
        path = urlsplit(value).path.lower()
    except ValueError:
        return False
    return path.endswith(_STATIC_SUFFIXES)


def classify_url(url: str) -> str:
    """Return ``js``, ``web``, ``api`` or ``url`` for an absolute HTTP URL."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "url"
    path = (parsed.path or "/").lower()
    if path.endswith((".js", ".mjs")):
        return "js"
    if path.endswith((".html", ".htm")) or path in ("", "/"):
        return "web"
    if _API_HINT.search(path) or parsed.query:
        return "api"
    return "url"


def _line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snippet(text: str, index: int, width: int = 160) -> str:
    start = max(0, index - width // 3)
    return text[start:start + width].replace("\n", " ").strip()


def _mask(value: str) -> str:
    value = str(value or "")
    if len(value) <= 8:
        return "*" * len(value)
    if len(value) <= 16:
        return value[:2] + "*" * (len(value) - 4) + value[-2:]
    return value[:6] + "*" * min(24, len(value) - 12) + value[-6:]


def _redact(text: str) -> str:
    """Mask credential-shaped values in snippets copied into reports."""
    value = str(text or "")
    value = re.sub(r"(?i)\bBearer\s+[^\s\"'<>]+", "Bearer [REDACTED]", value)
    value = re.sub(
        r"(?i)\b(authorization|cookie|set-cookie|x-auth-token|token|password|passwd|secret)\b\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",
        r"\1: [REDACTED]",
        value,
    )
    for _name, _severity, pattern in _SECRET_RULES:
        value = pattern.sub(
            lambda match: _mask(match.group(1) if match.groups() else match.group(0)),
            value,
        )
    return value


def _asset(kind: str, url: str, source: str = "", line: int = 0, method: str = "") -> Optional[dict]:
    absolute = _clean_url(url)
    if absolute:
        parsed = urlsplit(absolute)
        return {
            "kind": kind,
            "url": absolute,
            "scheme": parsed.scheme,
            "host": parsed.netloc,
            "path": parsed.path or "/",
            "path_template": normalize_path(parsed.path or "/"),
            "query_keys": sorted({name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)}),
            "method": method.upper() if method else "",
            "source": source,
            "line": int(line or 0),
            "seen_in_traffic": False,
        }
    # Relative API path literal, e.g. "/api/v1/orders".
    value = str(url or "").strip().strip("'\"")
    if not value.startswith("/") or value.startswith("//"):
        return None
    if any(char in value for char in (" ", "\n", "\r", "<", ">", "\\")):
        return None
    if value == "/" or _is_static(value):
        return None
    parsed = urlsplit(value)
    if not parsed.path:
        return None
    relative_kind = kind
    if kind == "api":
        relative_kind = classify_url(value)
    return {
        "kind": relative_kind,
        "url": value,
        "scheme": "",
        "host": "",
        "path": parsed.path,
        "path_template": normalize_path(parsed.path),
        "query_keys": sorted({name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)}),
        "method": method.upper() if method else "",
        "source": source,
        "line": int(line or 0),
        "seen_in_traffic": False,
    }


def _add_asset(groups: Dict[str, dict], item: Optional[dict]) -> None:
    if not item or len(groups) >= MAX_ASSETS * 4:
        return
    key = f"{item['kind']}|{item['url']}"
    entry = groups.get(key)
    if entry is None:
        entry = dict(item)
        entry["sources"] = [item.get("source", "")] if item.get("source") else []
        entry["count"] = 1
        groups[key] = entry
        return
    entry["count"] += 1
    if item.get("source") and item["source"] not in entry["sources"] and len(entry["sources"]) < 6:
        entry["sources"].append(item["source"])
    if not entry.get("line") and item.get("line"):
        entry["line"] = item["line"]
    if not entry.get("method") and item.get("method"):
        entry["method"] = item["method"]


def _secret_findings(text: str, asset_url: str, source: str = "", line_offset: int = 0) -> List[dict]:
    findings: List[dict] = []
    for name, severity, pattern in _SECRET_RULES:
        for match in pattern.finditer(text):
            value = match.group(1) if match.groups() else match.group(0)
            value = str(value or "").strip()
            if not value or _PLACEHOLDER.match(value) or value.lower() in _NON_SECRET:
                continue
            findings.append(
                {
                    "kind": "secret",
                    "type": name,
                    "severity": severity,
                    "asset": asset_url,
                    "source": source,
                    "line": _line_number(text, match.start()) + int(line_offset or 0),
                    "preview": _mask(value),
                    "snippet": _redact(_snippet(text, match.start())),
                }
            )
            if len(findings) >= MAX_FINDINGS:
                return findings
    return findings


def _sink_findings(text: str, asset_url: str, source: str = "", line_offset: int = 0) -> List[dict]:
    findings: List[dict] = []
    for name, title, pattern in _SINK_RULES:
        for match in pattern.finditer(text):
            findings.append(
                {
                    "kind": "sink",
                    "type": name,
                    "title": title,
                    "severity": "info",
                    "asset": asset_url,
                    "source": source,
                    "line": _line_number(text, match.start()) + int(line_offset or 0),
                    "snippet": _redact(_snippet(text, match.start())),
                }
            )
            if len(findings) >= MAX_FINDINGS:
                return findings
    return findings


def audit_js(text: str, asset_url: str = "", source: str = "") -> Dict[str, Any]:
    """Statically extract endpoints, secrets, source maps and DOM sinks from JS."""
    text = str(text or "")[:MAX_JS_TEXT]
    groups: Dict[str, dict] = {}
    for match in _URL_RE.finditer(text):
        url = _clean_url(match.group(0))
        if not url:
            continue
        _add_asset(groups, _asset(classify_url(url), url, source, _line_number(text, match.start())))
    for match in _QUOTED_PATH_RE.finditer(text):
        _add_asset(groups, _asset("api", match.group(1), source, _line_number(text, match.start())))
    for match in _JS_CALL_RE.finditer(text):
        method = ""
        if match.group(1).lower().startswith("axios."):
            method = (match.group(2) or "").upper()
        _add_asset(groups, _asset("api", match.group(3), source, _line_number(text, match.start()), method))
    for match in _XHR_OPEN_RE.finditer(text):
        _add_asset(groups, _asset("api", match.group(2), source, _line_number(text, match.start()), match.group(1)))
    endpoints = [item for item in groups.values() if item["kind"] in ("api", "url")]
    source_maps = [
        {"asset": asset_url, "url": _clean_url(match.group(1)) or match.group(1), "line": _line_number(text, match.start())}
        for match in _SOURCE_MAP_RE.finditer(text)
    ]
    secrets = _secret_findings(text, asset_url, source)
    sinks = _sink_findings(text, asset_url, source)
    return {
        "asset": asset_url,
        "source": source,
        "bytes": len(text.encode("utf-8", "replace")),
        "endpoints": endpoints[:MAX_ENDPOINTS],
        "endpoint_count": len(endpoints),
        "source_maps": source_maps[:20],
        "secrets": secrets,
        "secret_count": len(secrets),
        "sinks": sinks,
        "sink_count": len(sinks),
        "findings": secrets + sinks,
    }


def audit_html(text: str, page_url: str = "", source: str = "") -> Dict[str, Any]:
    """Extract script/form/link references from an HTML body without execution."""
    text = str(text or "")[:MAX_JS_TEXT]
    groups: Dict[str, dict] = {}
    js_urls: List[str] = []
    for match in _SCRIPT_SRC_RE.finditer(text):
        absolute = urljoin(page_url, match.group(1)) if page_url else match.group(1)
        clean = _clean_url(absolute)
        if clean:
            js_urls.append(clean)
            _add_asset(groups, _asset("js", clean, source, _line_number(text, match.start())))
    for match in _FORM_ACTION_RE.finditer(text):
        absolute = urljoin(page_url, match.group(1)) if page_url else match.group(1)
        _add_asset(groups, _asset("api", absolute, source, _line_number(text, match.start()), "POST"))
    for match in _HREF_RE.finditer(text):
        absolute = urljoin(page_url, match.group(1)) if page_url else match.group(1)
        item = _asset("web", absolute, source, _line_number(text, match.start()))
        if item:
            _add_asset(groups, item)
    inline = audit_js(text, page_url, source)
    for item in inline.get("endpoints", []):
        _add_asset(groups, item)
    return {
        "page": page_url,
        "js_urls": sorted(set(js_urls)),
        "assets": list(groups.values()),
        "inline": inline,
    }


def _walk(root: str) -> List[str]:
    paths: List[str] = []
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(
            name for name in dirs
            if name not in {".git", ".gradle", "build", "node_modules", "__pycache__"}
        )
        for name in sorted(files):
            if os.path.splitext(name)[1].lower() in SOURCE_EXTENSIONS:
                paths.append(os.path.join(base, name))
    return paths


def scan_sources(root: str, package: str = "", max_files: int = MAX_FILES) -> Dict[str, Any]:
    """Inventory URLs, API paths and JS/HTML assets under a decompiled tree."""
    root = str(root or "").strip()
    result: Dict[str, Any] = {
        "ok": True,
        "package": package,
        "sources_dir": os.path.abspath(root) if root else "",
        "scanned_files": 0,
        "bytes": 0,
        "endpoints": [],
        "js_assets": [],
        "web_urls": [],
        "secrets": [],
        "findings": [],
        "errors": [],
        "limitations": [],
    }
    if not root:
        result["ok"] = False
        result["errors"].append("未提供反编译源码目录")
        return result
    if not os.path.isdir(root):
        result["ok"] = False
        result["errors"].append(f"源码目录不存在: {root}")
        return result

    groups: Dict[str, dict] = {}
    js_groups: Dict[str, dict] = {}
    web_groups: Dict[str, dict] = {}
    findings: List[dict] = []
    scanned = 0
    total_bytes = 0
    truncated_files = False
    for path in _walk(root):
        if scanned >= max(1, int(max_files or MAX_FILES)):
            truncated_files = True
            break
        if total_bytes >= MAX_TOTAL_BYTES or len(groups) >= MAX_ASSETS * 4:
            result["limitations"].append("达到源码扫描上限，结果已截断")
            break
        try:
            size = os.path.getsize(path)
            if size > MAX_FILE_BYTES:
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read(MAX_FILE_BYTES)
        except OSError as exc:
            result["errors"].append(f"{path}: {exc}")
            continue
        scanned += 1
        total_bytes += len(text)
        relative = os.path.relpath(path, root)
        ext = os.path.splitext(path)[1].lower()

        for match in _URL_RE.finditer(text):
            url = _clean_url(match.group(0))
            if not url:
                continue
            kind = classify_url(url)
            _add_asset(groups, _asset(kind, url, relative, _line_number(text, match.start())))
            if kind == "js":
                _add_asset(js_groups, _asset("js", url, relative, _line_number(text, match.start())))
            elif kind == "web":
                _add_asset(web_groups, _asset("web", url, relative, _line_number(text, match.start())))

        if ext in JS_EXTENSIONS or ext in HTML_EXTENSIONS or ext in (".java", ".kt", ".smali", ".xml", ".json"):
            for match in _QUOTED_PATH_RE.finditer(text):
                item = _asset("api", match.group(1), relative, _line_number(text, match.start()))
                if item:
                    # In resource XML, a path-looking string must have an API hint;
                    # this avoids collecting drawable/asset paths as endpoints.
                    if ext == ".xml" and item.get("kind") == "api" and not _API_HINT.search(item["path"]):
                        continue
                    _add_asset(js_groups if item.get("kind") == "js" else web_groups if item.get("kind") == "web" else groups, item)

        if ext in JS_EXTENSIONS:
            js_url = f"file:///{relative.lstrip('/')}"
            js_groups.setdefault(
                js_url,
                {
                    "kind": "js",
                    "url": js_url,
                    "scheme": "file",
                    "host": "",
                    "path": "/" + relative.replace(os.sep, "/"),
                    "path_template": "/" + relative.replace(os.sep, "/"),
                    "query_keys": [],
                    "method": "",
                    "source": relative,
                    "line": 0,
                    "seen_in_traffic": False,
                    "sources": [relative],
                    "count": 1,
                },
            )
            audit = audit_js(text, js_url, relative)
            js_groups[js_url]["source_maps"] = audit.get("source_maps", [])[:20]
            for item in audit.get("endpoints", []):
                _add_asset(groups, item)
            findings.extend(audit.get("findings", []))
            result["limitations"].append("JS 静态分析仅做文本/正则提取，不执行脚本")
        elif ext in HTML_EXTENSIONS:
            page = f"file:///{relative.lstrip('/')}"
            page_audit = audit_html(text, page, relative)
            for item in page_audit.get("assets", []):
                if item.get("kind") == "js":
                    _add_asset(js_groups, item)
                elif item.get("kind") == "web":
                    _add_asset(web_groups, item)
                else:
                    _add_asset(groups, item)
            findings.extend(page_audit.get("inline", {}).get("findings", []))

    endpoints = [item for item in groups.values() if item.get("kind") in ("api", "url")]
    endpoints.sort(key=lambda item: (item.get("host", ""), item.get("path", ""), item.get("method", "")))
    js_assets = sorted(js_groups.values(), key=lambda item: item.get("url", ""))
    web_urls = sorted(web_groups.values(), key=lambda item: item.get("url", ""))
    unique_findings: List[dict] = []
    seen = set()
    for item in findings:
        key = (item.get("kind"), item.get("type"), item.get("line"), item.get("asset"), item.get("snippet"))
        if key in seen:
            continue
        seen.add(key)
        unique_findings.append(item)
    result.update(
        {
            "scanned_files": scanned,
            "bytes": total_bytes,
            "endpoints": endpoints[:MAX_ENDPOINTS],
            "js_assets": js_assets[:MAX_JS],
            "web_urls": web_urls[:MAX_JS],
            "secrets": [item for item in unique_findings if item.get("kind") == "secret"][:MAX_FINDINGS],
            "findings": unique_findings[:MAX_FINDINGS],
            "limits": {"files": max_files, "bytes": MAX_TOTAL_BYTES, "truncated": truncated_files},
        }
    )
    if truncated_files:
        result["limitations"].append(f"扫描文件数达到上限 {max_files}")
    return result


def is_js_record(record: dict) -> bool:
    url = str(record.get("url", "") or "")
    parsed = urlsplit(url)
    if parsed.path.lower().endswith((".js", ".mjs")):
        return True
    content_type = _header_value(record.get("resp_headers", record.get("response_headers", "")), "content-type").lower()
    if "javascript" in content_type or "ecmascript" in content_type:
        return True
    body = _body(record).lstrip()[:200]
    return bool(body and body.startswith(("(function", "function", "const ", "let ", "var ", "!function", "(()=>")))


def is_html_record(record: dict) -> bool:
    content_type = _header_value(record.get("resp_headers", record.get("response_headers", "")), "content-type").lower()
    if "text/html" in content_type or "application/xhtml" in content_type:
        return True
    return _body(record).lstrip().lower().startswith(("<!doctype html", "<html"))


def _scope_headers(records: Sequence[dict], host: str) -> List[Tuple[str, str]]:
    """Reuse auth/UA headers only from a captured request to the same host."""
    host = host.lower()
    for record in reversed(records):
        try:
            parsed = urlsplit(str(record.get("url", "")))
        except ValueError:
            continue
        if parsed.netloc.lower() != host:
            continue
        pairs = []
        for name, value in _header_pairs(_request_headers(record)):
            if name.lower() in {"host", "content-length", "content-type", "connection", "accept-encoding", "transfer-encoding"}:
                continue
            pairs.append((name, value))
        if pairs:
            return pairs
    return []


def _fetch_js(session: Any, url: str, records: Sequence[dict], timeout: float = 15.0) -> dict:
    parsed = urlsplit(url)
    headers = _scope_headers(records, parsed.netloc)
    try:
        record = session.traffic_send("GET", url, headers=headers, timeout=timeout, source="mcp-js")
    except Exception as exc:  # network errors are evidence, not a crash
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "record": record}


def collect_runtime_assets(
    records: Sequence[dict],
    session: Any = None,
    fetch_js: bool = True,
    max_js: int = 20,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Audit JS/HTML responses and optionally fetch JS referenced by captured pages."""
    captured_hosts = set()
    for record in records:
        try:
            captured_hosts.add(urlsplit(str(record.get("url", ""))).netloc.lower())
        except ValueError:
            continue
    assets: Dict[str, dict] = {}
    findings: List[dict] = []
    endpoints: List[dict] = []
    errors: List[str] = []
    skipped: List[dict] = []
    pages: List[dict] = []
    max_js = max(0, min(int(max_js or 0), MAX_JS))

    def add_asset(url: str, record: Optional[dict], text: str, source: str) -> None:
        clean = _clean_url(url)
        key = clean or url
        entry = assets.get(key)
        if entry is None:
            entry = {
                "url": clean or url,
                "host": urlsplit(clean or url).netloc,
                "captured": bool(record),
                "record_id": int(record.get("id", 0) or 0) if record else 0,
                "status": record.get("status", 0) if record else 0,
                "source": source,
                "bytes": len(text.encode("utf-8", "replace")),
                "analyzed": False,
                "endpoint_count": 0,
                "secret_count": 0,
                "sink_count": 0,
                "text": text[:MAX_JS_TEXT],
            }
            assets[key] = entry
        if text and not entry.get("text"):
            entry["text"] = text[:MAX_JS_TEXT]
        if record:
            entry["captured"] = True
            entry["record_id"] = int(record.get("id", 0) or 0)
            entry["status"] = record.get("status", 0)

    # Inline/response bodies first.
    for record in records:
        if is_js_record(record):
            body = _body(record)
            add_asset(str(record.get("url", "")), record, body, "capture")
        elif is_html_record(record):
            body = _body(record)
            page = audit_html(body, str(record.get("url", "")), "capture")
            pages.append({"url": str(record.get("url", "")), "record_id": int(record.get("id", 0) or 0), "js_urls": page["js_urls"][:50]})
            for src in page["js_urls"]:
                add_asset(src, None, "", "html-reference")
            endpoints.extend(page["inline"].get("endpoints", []))
            findings.extend(page["inline"].get("findings", []))

    # Analyze what we already have.
    for entry in list(assets.values()):
        if entry.get("analyzed") or not entry.get("text"):
            continue
        audit = audit_js(entry["text"], entry["url"], entry.get("source", ""))
        entry["analyzed"] = True
        entry["endpoint_count"] = audit["endpoint_count"]
        entry["secret_count"] = audit["secret_count"]
        entry["sink_count"] = audit["sink_count"]
        endpoints.extend(audit["endpoints"])
        findings.extend(audit["findings"])
        entry["source_maps"] = audit["source_maps"]

    # Fetch only JS whose host has already been observed in the app's traffic.
    if fetch_js and session is not None:
        fetched = 0
        for url, entry in list(assets.items()):
            if fetched >= max_js:
                skipped.append({"url": url, "reason": "max_js_reached"})
                continue
            if entry.get("captured") or entry.get("text"):
                continue
            host = entry.get("host", "").lower()
            if not host or host not in captured_hosts:
                skipped.append({"url": url, "reason": "host_not_in_capture"})
                continue
            fetched += 1
            result = _fetch_js(session, url, records, timeout)
            if not result.get("ok"):
                errors.append(f"JS 获取失败 {url}: {result.get('error', '')}")
                entry["error"] = result.get("error", "")
                continue
            record = result["record"]
            body = _body(record)
            entry.update(
                {
                    "captured": True,
                    "fetched": True,
                    "record_id": int(record.get("id", 0) or 0),
                    "status": record.get("status", 0),
                    "bytes": len(body.encode("utf-8", "replace")),
                    "text": body[:MAX_JS_TEXT],
                }
            )
            audit = audit_js(body, url, "mcp-js")
            entry.update(
                {
                    "analyzed": True,
                    "endpoint_count": audit["endpoint_count"],
                    "secret_count": audit["secret_count"],
                    "sink_count": audit["sink_count"],
                    "source_maps": audit["source_maps"],
                }
            )
            endpoints.extend(audit["endpoints"])
            findings.extend(audit["findings"])

    # Deduplicate endpoint findings.
    grouped: Dict[str, dict] = {}
    for item in endpoints:
        key = f"{item.get('method', '')}|{item.get('host', '')}|{item.get('path_template', item.get('path', ''))}"
        if key not in grouped:
            grouped[key] = dict(item)
            grouped[key]["occurrences"] = 1
        else:
            grouped[key]["occurrences"] = grouped[key].get("occurrences", 1) + 1
    return {
        "assets": list(assets.values())[:MAX_JS * 2],
        "pages": pages[:50],
        "endpoints": list(grouped.values())[:MAX_ENDPOINTS],
        "findings": findings[:MAX_FINDINGS],
        "skipped": skipped[:50],
        "errors": errors[:20],
        "captured_hosts": sorted(captured_hosts),
    }


def merge_inventory(
    static: Dict[str, Any],
    runtime: Dict[str, Any],
    assets: Dict[str, Any],
    records: Sequence[dict],
    limit: int = 200,
) -> Dict[str, Any]:
    """Merge static and runtime inventories, marking endpoints seen on the wire."""
    limit = max(1, min(int(limit or 200), 1000))
    runtime_endpoints = list(runtime.get("endpoints") or [])
    merged: List[dict] = []
    for item in runtime_endpoints:
        copy = dict(item)
        copy["seen_in_traffic"] = True
        merged.append(copy)
    by_key = {
        f"{item.get('method', '')}|{item.get('host', '')}|{item.get('path_template', '')}": item
        for item in merged
    }
    by_path: Dict[str, dict] = {}
    for item in merged:
        by_path.setdefault(f"{item.get('host', '')}|{item.get('path_template', '')}", item)
        by_path.setdefault(f"|{item.get('path_template', '')}", item)
    seen = set(by_key)
    static_only = 0
    for item in static.get("endpoints") or []:
        host = item.get("host", "")
        template = item.get("path_template") or item.get("path") or ""
        key = f"{item.get('method', '')}|{host}|{template}"
        if key in seen:
            continue
        match = by_path.get(f"{host}|{template}")
        if match is None and not host:
            match = by_path.get(f"|{template}")
        if match is not None:
            match.setdefault("sources", [])
            if item.get("source") and item["source"] not in match["sources"] and len(match["sources"]) < 6:
                match["sources"].append(item["source"])
            match["seen_in_traffic"] = True
            seen.add(key)
            continue
        copy = dict(item)
        copy["seen_in_traffic"] = False
        copy["source_kind"] = "static"
        merged.append(copy)
        seen.add(key)
        static_only += 1

    # Runtime JS assets enrich static JS assets.
    js_by_url: Dict[str, dict] = {}
    for item in static.get("js_assets") or []:
        copy = dict(item)
        copy["captured"] = False
        copy["analyzed"] = False
        copy["endpoint_count"] = 0
        copy["secret_count"] = 0
        copy["sink_count"] = 0
        js_by_url[copy.get("url", "")] = copy
    for item in assets.get("assets") or []:
        url = item.get("url", "")
        entry = js_by_url.get(url)
        if entry is None:
            entry = {
                "kind": "js",
                "url": url,
                "host": item.get("host", ""),
                "source": item.get("source", ""),
                "sources": [item.get("source", "")],
                "captured": bool(item.get("captured")),
                "analyzed": bool(item.get("analyzed")),
                "endpoint_count": item.get("endpoint_count", 0),
                "secret_count": item.get("secret_count", 0),
                "sink_count": item.get("sink_count", 0),
                "record_id": item.get("record_id", 0),
                "bytes": item.get("bytes", 0),
                "source_maps": item.get("source_maps", [])[:20],
            }
            js_by_url[url] = entry
            continue
        entry.update(
            {
                "captured": bool(item.get("captured")),
                "analyzed": bool(item.get("analyzed")),
                "endpoint_count": item.get("endpoint_count", 0),
                "secret_count": item.get("secret_count", 0),
                "sink_count": item.get("sink_count", 0),
                "record_id": item.get("record_id", 0),
                "bytes": item.get("bytes", 0),
                "source_maps": item.get("source_maps", [])[:20],
            }
        )

    hosts: Dict[str, int] = {}
    for item in merged:
        host = item.get("host", "")
        if host:
            hosts[host] = hosts.get(host, 0) + int(item.get("count", 1) or 1)
    findings = list(assets.get("findings") or [])
    return {
        "endpoints": merged[:limit],
        "total_endpoints": len(merged),
        "static_only": static_only,
        "hosts": [{"host": key, "requests": value} for key, value in sorted(hosts.items())],
        "js_assets": sorted(js_by_url.values(), key=lambda item: item.get("url", ""))[:MAX_JS],
        "js_findings": findings[:MAX_FINDINGS],
        "web_pages": list(assets.get("pages") or [])[:50],
        "records": len(records),
        "limits": {"endpoints": limit, "js": MAX_JS},
    }


def build_agent_brief(
    package: str,
    inventory: Dict[str, Any],
    static: Dict[str, Any],
    runtime: Dict[str, Any],
    actions: Optional[Sequence[dict]] = None,
    scan: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """A redacted, agent-consumable brief.  Never includes auth header values."""
    endpoints = []
    for item in (inventory.get("endpoints") or [])[:120]:
        endpoints.append(
            {
                "method": item.get("method", ""),
                "host": item.get("host", ""),
                "path": item.get("path", ""),
                "path_template": item.get("path_template", ""),
                "query_keys": item.get("query_keys", [])[:20],
                "body_keys": item.get("body_keys", [])[:20],
                "auth_headers": item.get("auth_headers", [])[:20],
                "sample_id": item.get("sample_id", 0),
                "seen_in_traffic": bool(item.get("seen_in_traffic")),
                "hints": item.get("hints", [])[:6],
            }
        )
    js_assets = []
    for item in (inventory.get("js_assets") or [])[:60]:
        js_assets.append(
            {
                "url": item.get("url", ""),
                "host": item.get("host", ""),
                "captured": bool(item.get("captured")),
                "analyzed": bool(item.get("analyzed")),
                "endpoint_count": item.get("endpoint_count", 0),
                "secret_count": item.get("secret_count", 0),
                "sink_count": item.get("sink_count", 0),
                "source_maps": item.get("source_maps", [])[:20],
            }
        )
    findings = []
    for item in (inventory.get("js_findings") or [])[:80]:
        findings.append(
            {
                "kind": item.get("kind", ""),
                "type": item.get("type", ""),
                "severity": item.get("severity", ""),
                "asset": item.get("asset", ""),
                "line": item.get("line", 0),
                "preview": _redact(item.get("preview", "")),
                "snippet": _redact(str(item.get("snippet", ""))[:160]),
            }
        )
    scan_summary = None
    if isinstance(scan, dict):
        scan_summary = {
            "requests": scan.get("requests", 0),
            "truncated": bool(scan.get("truncated")),
            "summary": scan.get("summary", {}),
            "findings": [
                {
                    "check": item.get("check", ""),
                    "severity": item.get("severity", ""),
                    "title": item.get("title", ""),
                    "endpoint": item.get("endpoint", ""),
                }
                for item in (scan.get("findings") or [])[:60]
            ],
        }
    next_actions = [
        "用 traffic_search/traffic_get 复核 sample_id 对应的完整请求与响应；不要在群聊/公开报告中粘贴 Authorization/Cookie。",
        "用 http_replay 修改路径/查询/JSON 字段验证越权；每个请求都会记入捕获缓冲。",
    ]
    if js_assets:
        next_actions.append("对 js_assets 中的 Web 入口做 JS 端点、source map、密钥和 DOM sink 复核；静态提取不等于漏洞。")
    if not scan_summary:
        next_actions.append("确认授权范围后再调用 api_scan(ids=[...], checks=[...]) 做主动探测；默认不自动发包。")
    else:
        next_actions.append("阅读 server_findings.json 中的 req/resp 摘要，人工确认误报与业务影响。")
    if actions:
        next_actions.append("按 UI 功能点动作表复现高价值页面，补充未触发的业务流程（登录后、支付前等）。")
    return {
        "schema": "badger.agent_brief.v1",
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "package": package,
        "scope": "仅限已授权 App 及其抓包中出现的服务端主机",
        "summary": {
            "captured_records": int(runtime.get("records", 0) or 0),
            "endpoints": inventory.get("total_endpoints", 0),
            "static_only": inventory.get("static_only", 0),
            "hosts": len(inventory.get("hosts") or []),
            "js_assets": len(js_assets),
            "js_findings": len(findings),
        },
        "endpoints": endpoints,
        "js_assets": js_assets,
        "web_findings": findings,
        "server_scan": scan_summary,
        "ui_actions": list(actions or [])[:40],
        "constraints": [
            "仅测试已获书面授权的 App/服务端",
            "不要扫描未出现在抓包中的主机",
            "主动探测需显式开启 api_scan；默认只做被动采集与静态分析",
            "handoff 中不包含 Authorization/Cookie/token 值，使用 traffic_get(sample_id) 获取原始请求",
        ],
        "next_actions": next_actions,
        "artifacts": {},
    }


def _safe_name(value: str, fallback: str = "unknown") -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "")).strip("._")
    return value[:120] or fallback


def save_artifacts(
    analysis_dir: str,
    package: str,
    payload: Dict[str, Any],
    assets: Optional[Sequence[dict]] = None,
) -> Dict[str, Any]:
    """Write recon JSON, agent brief and full JS bodies for the next agent."""
    target = os.path.join(analysis_dir, _safe_name(package, "app"))
    js_dir = os.path.join(target, "web", "js")
    os.makedirs(js_dir, exist_ok=True)
    artifacts: Dict[str, Any] = {
        "dir": os.path.abspath(target),
        "recon_json": os.path.join(target, "api_recon.json"),
        "agent_brief_json": os.path.join(target, "agent_brief.json"),
        "agent_brief_md": os.path.join(target, "agent_brief.md"),
        "js_dir": os.path.abspath(js_dir),
    }
    saved_js = []
    for asset in assets or []:
        text = asset.get("text")
        if not text:
            continue
        url = str(asset.get("url", ""))
        digest = hashlib.sha1(url.encode("utf-8", "replace")).hexdigest()[:16]
        name = _safe_name(os.path.basename(urlsplit(url).path) or "asset", "asset")
        if not name.lower().endswith((".js", ".mjs")):
            name += ".js"
        path = os.path.join(js_dir, f"{digest}_{name}")
        with open(path, "w", encoding="utf-8", errors="replace") as handle:
            handle.write(text)
        saved_js.append({"url": url, "path": os.path.abspath(path), "bytes": len(text.encode("utf-8", "replace"))})
    artifacts["js_files"] = saved_js or list((payload.get("artifacts") or {}).get("js_files") or [])
    public = {key: value for key, value in payload.items() if key not in {"_assets"}}
    brief = public.get("agent_brief") or {}
    brief.setdefault("artifacts", {})
    brief["artifacts"].update(
        {
            "recon_json": os.path.abspath(artifacts["recon_json"]),
            "js_dir": os.path.abspath(js_dir),
            "har": (public.get("artifacts") or {}).get("har", ""),
            "server_findings": (public.get("artifacts") or {}).get("server_findings", ""),
        }
    )
    public["agent_brief"] = brief
    public["artifacts"] = dict(public.get("artifacts") or {}, **artifacts)
    with open(artifacts["recon_json"], "w", encoding="utf-8") as handle:
        json.dump(public, handle, ensure_ascii=False, indent=2)
    with open(artifacts["agent_brief_json"], "w", encoding="utf-8") as handle:
        json.dump(brief, handle, ensure_ascii=False, indent=2)
    lines = [
        f"# Agent handoff — {package or 'app'}",
        "",
        f"- 生成时间: {brief.get('generated', '')}",
        f"- 范围: {brief.get('scope', '')}",
        f"- 端点: {brief.get('summary', {}).get('endpoints', 0)}",
        f"- JS 资源: {brief.get('summary', {}).get('js_assets', 0)}",
        f"- JS 发现: {brief.get('summary', {}).get('js_findings', 0)}",
        "",
        "## 下一步",
    ]
    lines.extend(f"- {item}" for item in brief.get("next_actions", []))
    lines.extend(["", "## 约束"])
    lines.extend(f"- {item}" for item in brief.get("constraints", []))
    with open(artifacts["agent_brief_md"], "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return artifacts
