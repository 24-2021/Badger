import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.api_recon import (
    audit_js,
    build_agent_brief,
    collect_runtime_assets,
    merge_inventory,
    save_artifacts,
    scan_sources,
)


def _tree(tmp_path):
    src = tmp_path / "sources" / "com" / "demo"
    src.mkdir(parents=True)
    (src / "Api.java").write_text(
        'String base = "https://api.example.test/v1";\n'
        'String users = "/api/v1/users/42";\n'
        'String js = "https://cdn.example.test/static/app.js";\n',
        encoding="utf-8",
    )
    (tmp_path / "sources" / "assets").mkdir(parents=True)
    (tmp_path / "sources" / "assets" / "web.js").write_text(
        'const orders = "/api/v1/orders";\n'
        'fetch("/api/v1/me");\n'
        'const key = "AKIAABCDEFGHIJKLMNOP";\n'
        'document.getElementById("x").innerHTML = input;\n'
        '//# sourceMappingURL=web.js.map\n',
        encoding="utf-8",
    )
    (tmp_path / "sources" / "assets" / "index.html").write_text(
        '<html><script src="/static/vendor.js"></script>'
        '<form action="/api/v1/login" method="post"></form></html>',
        encoding="utf-8",
    )
    return tmp_path / "sources"


def test_scan_sources_extracts_api_js_and_findings(tmp_path):
    root = _tree(tmp_path)
    result = scan_sources(str(root), "com.example.app")
    assert result["ok"] is True
    urls = {item["url"] for item in result["endpoints"]}
    assert "https://api.example.test/v1" in urls
    assert "/api/v1/users/42" in urls
    assert "/api/v1/orders" in urls
    assert "/api/v1/login" in urls
    js_urls = {item["url"] for item in result["js_assets"]}
    assert "https://cdn.example.test/static/app.js" in js_urls
    assert any(item["url"].endswith("web.js") for item in result["js_assets"])
    assert "/static/vendor.js" in js_urls
    assert any(item["type"] == "aws_access_key" for item in result["findings"])
    assert any(item["type"] == "innerHTML" for item in result["findings"])
    inventory = merge_inventory(result, {}, {"assets": [], "findings": []}, [])
    brief = build_agent_brief("com.example.app", inventory, result, {})
    assert any(item.get("source_maps") for item in brief["js_assets"])


def test_audit_js_handles_fetch_xhr_secrets_and_source_maps():
    text = (
        'fetch("/api/v1/items");'
        'axios.post("/api/v1/orders", data);'
        'const x = new XMLHttpRequest(); x.open("DELETE", "/api/v1/items/7");'
        'const token = "Bearer abcdefghijklmnopqrstuvwxyz";'
        'window.open(next);'
        '//# sourceMappingURL=main.js.map'
    )
    result = audit_js(text, "https://web.example.test/main.js")
    paths = {(item["url"], item["method"]) for item in result["endpoints"]}
    assert ("/api/v1/items", "") in paths
    assert ("/api/v1/orders", "POST") in paths
    assert ("/api/v1/items/7", "DELETE") in paths
    assert result["secret_count"] >= 1
    assert result["sink_count"] >= 1
    assert result["source_maps"][0]["url"] == "main.js.map"
    # The preview is masked, never a usable credential.
    assert all("*" in item["preview"] for item in result["secrets"])


class _Capture:
    def __init__(self):
        self._cursor = 0
        self.items = []

    @property
    def cursor(self):
        return self._cursor

    def add(self, item):
        self._cursor += 1
        item = dict(item, id=self._cursor)
        self.items.append(item)
        return item

    def poll(self, after=0, limit=100):
        events = [item for item in self.items if item["id"] > after][:limit]
        return {"events": events, "cursor": self._cursor}

    def snapshot(self):
        return list(self.items)


class _Session:
    def __init__(self):
        self.capture = _Capture()
        self.fetched = []

    def traffic_send(self, method, url, headers=None, timeout=15.0, source="mcp"):
        self.fetched.append((method, url, headers))
        return self.capture.add(
            {
                "source": source,
                "method": method,
                "url": url,
                "status": 200,
                "resp_headers": "Content-Type: application/javascript\r\n",
                "resp_body": 'fetch("/api/v1/fetched");',
            }
        )


def test_collect_runtime_assets_fetches_only_captured_hosts():
    session = _Session()
    page = session.capture.add(
        {
            "source": "proxy",
            "method": "GET",
            "url": "https://app.example.test/home",
            "status": 200,
            "req_headers": "Cookie: sid=secret\r\n",
            "resp_headers": "Content-Type: text/html\r\n",
            "resp_body": '<script src="/static/app.js"></script><script src="https://cdn.example.test/lib.js"></script>',
        }
    )
    direct = session.capture.add(
        {
            "source": "proxy",
            "method": "GET",
            "url": "https://app.example.test/static/inline.js",
            "status": 200,
            "resp_headers": "Content-Type: application/javascript\r\n",
            "resp_body": 'fetch("/api/v1/inline");',
        }
    )
    result = collect_runtime_assets(session.capture.snapshot(), session, fetch_js=True, max_js=5)
    assert direct["id"]
    assert page["id"]
    fetched_urls = {url for _method, url, _headers in session.fetched}
    assert "https://app.example.test/static/app.js" in fetched_urls
    assert "https://cdn.example.test/lib.js" not in fetched_urls  # host was not captured
    assert any(item["url"].endswith("/api/v1/fetched") for item in result["endpoints"])
    assert any(item["url"].endswith("/api/v1/inline") for item in result["endpoints"])
    assert any(item.get("reason") == "host_not_in_capture" for item in result["skipped"])


def test_merge_inventory_and_agent_brief_redacts_auth_values(tmp_path):
    static = {
        "endpoints": [
            {
                "kind": "api",
                "url": "/api/v1/users/42",
                "scheme": "",
                "host": "",
                "path": "/api/v1/users/42",
                "path_template": "/api/v1/users/{id}",
                "query_keys": [],
                "method": "",
                "source": "Api.java",
                "line": 2,
                "seen_in_traffic": False,
            }
        ],
        "js_assets": [],
    }
    runtime = {
        "endpoints": [
            {
                "method": "GET",
                "host": "api.example.test",
                "path": "/api/v1/users/42",
                "path_template": "/api/v1/users/{id}",
                "count": 1,
                "sample_id": 7,
                "query_keys": [],
                "body_keys": [],
                "auth_headers": ["authorization"],
                "hints": ["带鉴权头"],
            }
        ]
    }
    inventory = merge_inventory(static, runtime, {"assets": [], "findings": []}, [{"id": 7}])
    users = next(item for item in inventory["endpoints"] if item["path_template"] == "/api/v1/users/{id}")
    assert users["seen_in_traffic"] is True
    assert users["sample_id"] == 7
    assert inventory["static_only"] == 0
    brief = build_agent_brief("com.example.app", inventory, static, runtime)
    serialized = json.dumps(brief, ensure_ascii=False)
    assert "Bearer" not in serialized
    assert "sid=secret" not in serialized
    assert brief["endpoints"][0]["auth_headers"] == ["authorization"]
    assert brief["constraints"]
    assert brief["next_actions"]
    findings_brief = build_agent_brief(
        "com.example.app",
        {
            "endpoints": [],
            "js_assets": [],
            "js_findings": [
                {
                    "kind": "secret",
                    "type": "bearer",
                    "severity": "high",
                    "asset": "https://web.example.test/app.js",
                    "line": 1,
                    "preview": "abcdef**************uvwxyz",
                    "snippet": 'fetch("/x"); const token = "Bearer abcdefghijklmnopqrstuvwxyz";',
                }
            ],
        },
        {},
        {},
    )
    serialized_finding = json.dumps(findings_brief, ensure_ascii=False)
    assert "abcdefghijklmnopqrstuvwxyz" not in serialized_finding
    assert "[REDACTED]" in serialized_finding


def test_save_artifacts_writes_recon_brief_and_js(tmp_path):
    payload = {
        "package": "com.example.app",
        "agent_brief": {"summary": {"endpoints": 1}, "constraints": [], "next_actions": []},
        "artifacts": {},
    }
    assets = [{"url": "https://app.example.test/static/app.js", "text": "fetch('/api/v1/x');"}]
    artifacts = save_artifacts(str(tmp_path), "com.example.app", payload, assets)
    assert os.path.isfile(artifacts["recon_json"])
    assert os.path.isfile(artifacts["agent_brief_json"])
    assert os.path.isfile(artifacts["agent_brief_md"])
    with open(artifacts["agent_brief_json"], encoding="utf-8") as handle:
        saved = json.load(handle)
    assert saved["artifacts"]["js_dir"] == artifacts["js_dir"]
    assert len(artifacts["js_files"]) == 1
    assert os.path.isfile(artifacts["js_files"][0]["path"])


def test_merge_inventory_does_not_merge_static_host_into_other_host():
    static = {
        "endpoints": [
            {
                "kind": "api",
                "url": "https://staging.example.net/api/users/42",
                "scheme": "https",
                "host": "staging.example.net",
                "path": "/api/users/42",
                "path_template": "/api/users/{id}",
                "query_keys": [],
                "method": "GET",
                "source": "Api.java",
                "line": 3,
                "seen_in_traffic": False,
            }
        ],
        "js_assets": [],
    }
    runtime = {
        "endpoints": [
            {
                "method": "GET",
                "host": "api.example.com",
                "path": "/api/users/42",
                "path_template": "/api/users/{id}",
                "count": 2,
                "sample_id": 9,
                "query_keys": [],
                "body_keys": [],
                "auth_headers": [],
                "hints": [],
            }
        ]
    }
    inventory = merge_inventory(static, runtime, {"assets": [], "findings": []}, [{"id": 9}])
    by_host = {item.get("host"): item for item in inventory["endpoints"]}
    assert set(by_host) == {"api.example.com", "staging.example.net"}
    assert by_host["staging.example.net"]["seen_in_traffic"] is False
    assert by_host["api.example.com"]["seen_in_traffic"] is True
    assert inventory["static_only"] == 1
