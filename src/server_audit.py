"""Server-side (API) attack surface inventory and active probing.

The module consumes capture records produced by the proxy, Frida ``http_trace``
hooks and ``http_send``/``http_replay`` so the AI tests the service behind the
app with the exact requests the app sends.  Every probe goes back through
``AutomationSession.traffic_send``, which keeps the GUI table, ``capture_poll``
and HAR export consistent.

Only endpoints taken from an authorized capture are probed; the caller passes
explicit capture ids or a host filter.  Nothing is discovered by scanning the
internet.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit, urlunsplit

CHECK_ORDER = ["errors", "unauth", "idor", "cors", "methods"]
CHECK_TITLES = {
    "errors": "错误信息泄露（被动）",
    "unauth": "去鉴权重放",
    "idor": "IDOR 编号递增",
    "cors": "CORS 配置",
    "methods": "允许的 HTTP 方法",
}

AUTH_HEADERS = {
    "authorization",
    "cookie",
    "x-token",
    "token",
    "x-auth-token",
    "x-access-token",
    "x-api-key",
    "api-key",
    "access-token",
    "x-session-id",
}

_DIGITS = re.compile(r"^\d{1,12}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,64}$")
_ERROR_HINTS = re.compile(
    r"(java\.lang\.[A-Za-z]+Exception|at\s+[a-z][\w.]+\.[A-Za-z0-9_$]+\(|"
    r"SQLException|SQL syntax|ORA-\d{5}|stack trace|Traceback \(most recent call|"
    r"root:x:0:0:|/home/\w+/|Exception in thread|undefined index|"
    r"Whitelabel Error Page|System\.NullReferenceException)",
    re.IGNORECASE,
)
_SOFT_FAIL = re.compile(
    r"(未登录|请先登录|无权限|没有权限|不存在|unauthorized|forbidden|access denied|not found|"
    r"login required|invalid token|token expired|permission denied)",
    re.IGNORECASE,
)


def _header_pairs(text: str) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    for line in str(text or "").replace("\r\n", "\n").split("\n"):
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip()
        if name:
            pairs.append((name, value.strip()))
    return pairs


def _pair_names(pairs: Sequence[Tuple[str, str]]) -> List[str]:
    return [name.lower() for name, _value in pairs]


def _body_keys(text: str, content_type: str) -> List[str]:
    body = str(text or "").strip()
    if not body or len(body) > 65536:
        return []
    lowered = content_type.lower()
    if "json" in lowered or body[:1] in "{[":
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return []
        if isinstance(data, dict):
            return sorted(str(key) for key in data.keys())
        if isinstance(data, list) and data and isinstance(data[0], dict):
            return sorted(str(key) for key in data[0].keys())
        return []
    if "x-www-form-urlencoded" in lowered or "=" in body:
        return sorted({name for name, _value in parse_qsl(body, keep_blank_values=True)})
    return []


def normalize_path(path: str) -> str:
    """Replace object identifiers with placeholders so samples group together."""
    segments = []
    for segment in (path or "/").split("/"):
        if _DIGITS.match(segment):
            segments.append("{id}")
        elif _UUID.match(segment):
            segments.append("{uuid}")
        elif _HEX.match(segment):
            segments.append("{hex}")
        else:
            segments.append(segment)
    return "/".join(segments)


def _endpoint_key(method: str, scheme: str, host: str, template: str) -> str:
    return f"{method} {scheme}://{host}{template}"


def _sample_id(record: dict) -> int:
    try:
        return int(record.get("id", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _host_filter_match(needle: str, hostname: str, netloc: str) -> bool:
    if not needle:
        return True
    hostname = (hostname or "").lower().rstrip(".")
    netloc = (netloc or "").lower()
    if ":" in needle and not needle.startswith("["):
        return netloc == needle
    if hostname == needle or hostname.endswith("." + needle):
        return True
    # Preserve the historical shorthand "b.example" -> "b.example.com" while
    # never matching inside a label ("example.com" vs "notexample.com").
    return needle.count(".") < 2 and hostname.startswith(needle + ".")


def host_matches(host_filter: str, url: str) -> bool:
    """Return True when url's host equals the filter or is a subdomain of it.

    Avoids substring matching (``example.com`` must not match
    ``notexample.com`` or ``api.example.com.evil.net`` / path text).
    """
    needle = str(host_filter or "").strip().lower().rstrip(".")
    if not needle:
        return True
    try:
        parsed = urlsplit(str(url or ""))
    except ValueError:
        return False
    return _host_filter_match(needle, parsed.hostname or "", parsed.netloc or "")


def build_surface(records: Sequence[dict], host: str = "", limit: int = 200) -> Dict[str, object]:
    """Group capture records into an API inventory with parameters and hints."""
    host_needle = str(host or "").strip().lower().rstrip(".")
    limit = max(1, min(int(limit or 200), 1000))
    groups: Dict[str, dict] = {}
    parsed_count = 0
    for record in records:
        url = str(record.get("url", "") or "")
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            continue
        if host_needle and not _host_filter_match(host_needle, parsed.hostname or "", parsed.netloc):
            continue
        method = str(record.get("method", "GET") or "GET").upper()
        template = normalize_path(parsed.path or "/")
        key = _endpoint_key(method, parsed.scheme, parsed.netloc, template)
        entry = groups.get(key)
        if entry is None:
            entry = {
                "key": key,
                "method": method,
                "scheme": parsed.scheme,
                "host": parsed.netloc,
                "path": parsed.path or "/",
                "path_template": template,
                "count": 0,
                "sample_id": 0,
                "sample_url": url,
                "sample_status": 0,
                "statuses": [],
                "query_keys": [],
                "body_keys": [],
                "auth_headers": [],
                "content_types": [],
                "response_headers": [],
                "hints": [],
            }
            groups[key] = entry
        parsed_count += 1
        entry["count"] += 1
        if _sample_id(record) >= entry["sample_id"]:
            entry["sample_id"] = _sample_id(record)
            entry["sample_url"] = url
            entry["sample_status"] = record.get("status", 0)
        status = record.get("status", 0)
        if status not in entry["statuses"]:
            entry["statuses"].append(status)
        query_names = {name for name, _value in parse_qsl(parsed.query, keep_blank_values=True)}
        entry["query_keys"] = sorted(set(entry["query_keys"]) | query_names)
        request_headers = _header_pairs(str(record.get("req_headers", "")))
        names = _pair_names(request_headers)
        content_type = ""
        for name, value in request_headers:
            if name.lower() == "content-type":
                content_type = value
                break
        if content_type and content_type not in entry["content_types"]:
            entry["content_types"].append(content_type)
        entry["body_keys"] = sorted(
            set(entry["body_keys"]) | set(_body_keys(str(record.get("req_body", "")), content_type))
        )
        entry["auth_headers"] = sorted(set(entry["auth_headers"]) | (set(names) & AUTH_HEADERS))
        response_names = set(_pair_names(_header_pairs(str(record.get("resp_headers", "")))))
        entry["response_headers"] = sorted(set(entry["response_headers"]) | response_names)

    endpoints: List[dict] = []
    for entry in groups.values():
        hints: List[str] = []
        if "{id}" in entry["path_template"] or "{uuid}" in entry["path_template"]:
            hints.append("路径含对象编号：IDOR / 越权测试")
        if entry["auth_headers"]:
            hints.append("带鉴权头：可做去鉴权重放")
        else:
            hints.append("未观察到鉴权头：确认是否公开接口")
        if entry["scheme"] == "http":
            hints.append("明文 HTTP：可被中间人读取")
        if entry["query_keys"]:
            hints.append("URL 参数可改：越权/枚举/注入")
        if entry["body_keys"]:
            hints.append("JSON/表单字段可改：mass assignment / 越权")
        if "access-control-allow-origin" in entry["response_headers"]:
            hints.append("响应含 CORS 头：核对来源白名单")
        entry["hints"] = hints
        entry["statuses"] = sorted({int(v) for v in entry["statuses"] if isinstance(v, int)})
        endpoints.append(entry)
    endpoints.sort(key=lambda item: (item["host"], item["path_template"], item["method"]))
    hosts: Dict[str, int] = {}
    for item in endpoints:
        hosts[item["host"]] = hosts.get(item["host"], 0) + item["count"]
    return {
        "ok": True,
        "endpoints": endpoints[:limit],
        "total": len(endpoints),
        "records": parsed_count,
        "hosts": [{"host": key, "requests": value} for key, value in sorted(hosts.items())],
        "filters": {"host": host_needle, "limit": limit},
        "note": "端点全部来自已捕获流量；仅对授权目标执行 api_scan。",
    }


# ── active probing ──────────────────────────────────────────────────


def _safe_bytes(record: dict) -> int:
    return len(str(record.get("resp_body", "") or "").encode("utf-8", "replace"))


def _snippet(record: dict, size: int = 300) -> str:
    body = str(record.get("resp_body", "") or "")
    return body[:size]


def _soft_failure(record: dict) -> bool:
    status = int(record.get("status", 0) or 0)
    if status in (401, 403):
        return True
    body = str(record.get("resp_body", "") or "")[:2000]
    return bool(_SOFT_FAIL.search(body))


def _mutate_url(url: str) -> Optional[str]:
    """Bump the first numeric path segment or numeric query value."""
    parsed = urlsplit(url)
    segments = parsed.path.split("/")
    for index, segment in enumerate(segments):
        if _DIGITS.match(segment):
            try:
                value = int(segment) + 1
            except ValueError:
                continue
            if str(value) == segment:
                continue
            segments[index] = str(value)
            return urlunsplit((parsed.scheme, parsed.netloc, "/".join(segments), parsed.query, ""))
    query = parse_qsl(parsed.query, keep_blank_values=True)
    for index, (name, value) in enumerate(query):
        if not _DIGITS.match(value or ""):
            continue
        try:
            bumped = str(int(value) + 1)
        except ValueError:
            continue
        query[index] = (name, bumped)
        from urllib.parse import urlencode

        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""))
    return None


def _send(
    session,
    method: str,
    url: str,
    headers: List[Tuple[str, str]],
    body: str,
    timeout: float,
) -> dict:
    return session.traffic_send(
        method,
        url,
        headers=headers,
        body=body,
        timeout=timeout,
        source="mcp-probe",
    )


def _finding(
    check: str,
    severity: str,
    title: str,
    endpoint: str,
    evidence: str,
    request: dict,
    response: dict,
    recommendation: str,
) -> dict:
    return {
        "check": check,
        "severity": severity,
        "title": title,
        "endpoint": endpoint,
        "evidence": evidence[:500],
        "request": request,
        "response": response,
        "recommendation": recommendation,
    }


def probe(
    session,
    records: Sequence[dict],
    checks: Optional[Sequence[str]] = None,
    max_requests: int = 30,
    timeout: float = 15.0,
) -> Dict[str, object]:
    """Run a bounded, authorized set of server-side checks on captured requests."""
    selected = [record for record in records if str(record.get("url", "")).startswith(("http://", "https://"))]
    if not selected:
        raise ValueError("没有可探测的 HTTP 记录；先抓包或提供 ids/host")
    checks = [item for item in (checks or CHECK_ORDER) if item in CHECK_ORDER]
    if not checks:
        raise ValueError("checks 为空；可选: " + ", ".join(CHECK_ORDER))
    budget = max(1, min(int(max_requests or 30), 200))
    timeout = max(1.0, min(float(timeout or 15.0), 120.0))
    started = time.time()
    findings: List[dict] = []
    seen_errors: set = set()
    requests = 0
    truncated = False
    tested: set = set()

    def take() -> bool:
        nonlocal truncated
        if requests >= budget:
            truncated = True
            return False
        return True

    def endp(record: dict) -> str:
        parsed = urlsplit(str(record.get("url", "")))
        return _endpoint_key(
            str(record.get("method", "GET")).upper(),
            parsed.scheme,
            parsed.netloc,
            normalize_path(parsed.path or "/"),
        )

    for record in selected:
        endpoint = endp(record)
        tested.add(endpoint)
        base_pairs = _header_pairs(str(record.get("req_headers", "")))
        base_body = str(record.get("req_body", "") or "")
        base_status = int(record.get("status", 0) or 0)
        base_bytes = _safe_bytes(record)
        base_body_text = str(record.get("resp_body", "") or "")

        def request_summary(method: str, url: str, headers, body: str) -> dict:
            return {
                "method": method,
                "url": url,
                "headers": [f"{name}: {value}" for name, value in headers][:30],
                "body": body[:500],
            }

        def response_summary(resp: dict) -> dict:
            return {
                "id": resp.get("id"),
                "status": resp.get("status", 0),
                "bytes": _safe_bytes(resp),
                "ms": resp.get("ms", 0),
                "snippet": _snippet(resp),
                "error": resp.get("error", ""),
            }

        # Passive: error / stack disclosure in the captured response.
        if "errors" in checks and endpoint not in seen_errors:
            match = _ERROR_HINTS.search(base_body_text[:20000])
            if match:
                seen_errors.add(endpoint)
                findings.append(
                    _finding(
                        "errors",
                        "low",
                        "响应含异常/路径信息",
                        endpoint,
                        f"命中: {match.group(0)[:120]}",
                        request_summary(str(record.get("method")), str(record.get("url")), base_pairs, base_body),
                        response_summary(record),
                        "统一错误页面，关闭 debug/堆栈输出，移除服务器内部路径。",
                    )
                )

        if requests >= budget:
            truncated = True
            break

        header_names = _pair_names(base_pairs)
        has_auth = bool(set(header_names) & AUTH_HEADERS)

        if "unauth" in checks and has_auth and take():
            dropped = [(name, value) for name, value in base_pairs if name.lower() not in AUTH_HEADERS]
            resp = _send(session, str(record.get("method", "GET")), str(record.get("url")), dropped, base_body, timeout)
            requests += 1
            status = int(resp.get("status", 0) or 0)
            if 200 <= status < 300 and not _soft_failure(resp) and _safe_bytes(resp) > 0:
                findings.append(
                    _finding(
                        "unauth",
                        "high",
                        "去除鉴权头后仍返回成功",
                        endpoint,
                        f"原状态 {base_status} / 去鉴权后 {status}，响应 {_safe_bytes(resp)} 字节",
                        request_summary(str(record.get("method")), str(record.get("url")), dropped, base_body),
                        response_summary(resp),
                        "服务端逐个接口校验会话/令牌；不要仅依赖客户端隐藏入口。",
                    )
                )

        if "idor" in checks:
            mutated = _mutate_url(str(record.get("url", "")))
            if mutated and take():
                resp = _send(session, str(record.get("method", "GET")), mutated, base_pairs, base_body, timeout)
                requests += 1
                status = int(resp.get("status", 0) or 0)
                body_now = str(resp.get("resp_body", "") or "")
                changed = body_now.strip() != base_body_text.strip()
                if 200 <= status < 300 and _safe_bytes(resp) > 0 and changed and not _soft_failure(resp):
                    findings.append(
                        _finding(
                            "idor",
                            "high",
                            "对象编号 +1 后返回不同数据",
                            endpoint,
                            f"{record.get('url')} → {mutated}，状态 {base_status}→{status}，响应体有差异",
                            request_summary(str(record.get("method")), mutated, base_pairs, base_body),
                            response_summary(resp),
                            "对每个对象接口校验资源归属（owner/tenant 校验），不要仅凭自增编号授权。",
                        )
                    )

        if "cors" in checks and take():
            origin = "https://badger-test.invalid"
            cors_headers = [(name, value) for name, value in base_pairs if name.lower() != "origin"] + [
                ("Origin", origin)
            ]
            resp = _send(session, str(record.get("method", "GET")), str(record.get("url")), cors_headers, base_body, timeout)
            requests += 1
            resp_pairs = _header_pairs(str(resp.get("resp_headers", "")))
            allow = next((value for name, value in resp_pairs if name.lower() == "access-control-allow-origin"), "")
            creds = next(
                (value for name, value in resp_pairs if name.lower() == "access-control-allow-credentials"), ""
            )
            if allow and allow in ("*", origin):
                severity = "high" if allow == origin and str(creds).lower() == "true" else "medium"
                findings.append(
                    _finding(
                        "cors",
                        severity,
                        "CORS 回显任意来源" + ("且允许携带凭据" if severity == "high" else ""),
                        endpoint,
                        f"Origin={origin} → Access-Control-Allow-Origin={allow}, credentials={creds or '-'}",
                        request_summary(str(record.get("method")), str(record.get("url")), cors_headers, base_body),
                        response_summary(resp),
                        "按白名单返回固定来源；禁止在允许凭据时使用 '*' 或直接回显 Origin。",
                    )
                )

        if "methods" in checks and take():
            resp = _send(session, "OPTIONS", str(record.get("url", "")), base_pairs, "", timeout)
            requests += 1
            resp_pairs = _header_pairs(str(resp.get("resp_headers", "")))
            allow = next((value for name, value in resp_pairs if name.lower() in ("allow", "access-control-allow-methods")), "")
            if allow:
                risky = [name for name in ("TRACE", "TRACK", "DELETE", "PUT", "PATCH") if name in allow.upper()]
                findings.append(
                    _finding(
                        "methods",
                        "info",
                        "接口声明的方法集合",
                        endpoint,
                        f"Allow={allow}" + (f"；建议核对高风险方法 {', '.join(risky)}" if risky else ""),
                        request_summary("OPTIONS", str(record.get("url", "")), base_pairs, ""),
                        response_summary(resp),
                        "仅暴露业务需要的方法；TRACE/TRACK 应关闭，写方法需鉴权和 CSRF/CORS 保护。",
                    )
                )

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    return {
        "ok": True,
        "checks": checks,
        "requests": requests,
        "truncated": truncated,
        "endpoints_tested": sorted(tested),
        "findings": findings,
        "summary": {"total": len(findings), **counts},
        "elapsed": round(time.time() - started, 2),
        "note": "仅限你拥有或已获书面授权的目标；所有探测请求已写入抓包缓冲（source=mcp-probe）。",
    }


def save_findings(analysis_dir: str, package: str, result: Dict[str, object]) -> str:
    target_dir = os.path.join(analysis_dir, package)
    os.makedirs(target_dir, exist_ok=True)
    path = os.path.join(target_dir, "server_findings.json")
    payload = dict(result)
    payload["package"] = package
    payload["saved"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
    return os.path.abspath(path)
