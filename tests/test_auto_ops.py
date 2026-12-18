import os
import sys
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pytest

import src.auto_ops as auto_ops
from src.auto_ops import AutoOps
from src.automation import AutomationError, AutomationSession


class FakeFrida:
    def __init__(self):
        self.attached = False
        self.package = ""


class FakeCapture:
    def snapshot(self):
        return [
            {
                "id": 1,
                "source": "proxy",
                "method": "GET",
                "url": "https://api.example.test/user",
                "status": 200,
                "request_headers": {},
                "request_body": "",
                "response_headers": {},
                "response_body": "{}",
            }
        ]


class FakeSession:
    def __init__(self, tmp_path):
        self.root = tmp_path
        self.analysis_dir = str(tmp_path)
        self.serial = "emulator-5554"
        self.frida = FakeFrida()
        self.capture = FakeCapture()
        self.calls = []
        self.generated = {
            "ok": True,
            "package": "com.example.app",
            "scanned_files": 3,
            "matched_files": 2,
            "hook_dir": str(self.root / "generated"),
            "scripts": [
                {
                    "topic": "crypto",
                    "title": "加密与摘要",
                    "filename": "gen_com.example.app_crypto.js",
                    "path": str(self.root / "generated" / "gen_com.example.app_crypto.js"),
                    "targets": 2,
                    "classes": ["A"],
                    "bytes": 100,
                }
            ],
        }

    def status(self):
        return {"selected_serial": self.serial}

    def list_devices(self):
        return {"devices": [{"serial": self.serial, "online": True}]}

    def list_emulators(self):
        return {"avds": ["Pixel_API_34"]}

    def set_serial(self, serial):
        self.calls.append(("set_serial", serial))
        self.serial = serial
        return serial

    def start_emulator(self, avd, no_window, wipe_data, wait, timeout):
        self.calls.append(("start_emulator", avd, no_window, wipe_data, wait, timeout))
        self.serial = "emulator-5554"
        return {"avd": avd, "serial": self.serial}

    def connect_device(self, address):
        self.calls.append(("connect_device", address))
        self.serial = address
        return {"address": address}

    def install_app(self, path, reinstall=True):
        self.calls.append(("install_app", path, reinstall))
        return {"package": "com.example.app", "path": path}

    def launch_app(self, package):
        self.calls.append(("launch_app", package))
        return {"package": package, "launched": True}

    def analyze_apk(self, package="", apk_path="", output_dir="", use_jadx=True, jadx_path="", top=40):
        self.calls.append(("analyze_apk", package, apk_path, use_jadx))
        return {
            "package": package or "com.example.app",
            "apk_files": [str(self.root / "base.apk")],
            "scanned_files": 10,
            "finding_count": 1,
            "counts": {"high": 1},
            "errors": [],
            "decompiled_dir": str(self.root / "jadx"),
            "findings_json": str(self.root / "findings.json"),
            "report_html": str(self.root / "report.html"),
            "findings": [{"title": "hardcoded key"}],
            "log_tail": [],
        }

    def hook_generate(self, package, topics=None, class_filter="", method_filter="", max_targets=60, sources_dir=""):
        self.calls.append(("hook_generate", package, tuple(topics or ()), class_filter, method_filter, max_targets, sources_dir))
        return dict(self.generated)

    def proxy_start(self, *args, **kwargs):
        self.calls.append(("proxy_start", args, kwargs))
        return {"active": True, "port": args[0] if args else 8899}

    def capture_poll(self, after=0, limit=100):
        self.calls.append(("capture_poll", after, limit))
        return {"events": [{"id": 1}], "cursor": 1, "active": True, "total": 1}

    def api_surface(self, host="", source="", limit=200):
        self.calls.append(("api_surface", host, source, limit))
        return {"endpoints": [{"method": "GET", "path": "/user"}], "count": 1}

    def proxy_export_har(self, path):
        self.calls.append(("proxy_export_har", path))
        return {"path": path, "entries": 1}

    def api_scan(self, ids=None, host="", checks=None, max_requests=30, timeout=15.0, package=""):
        self.calls.append(("api_scan", ids, host, checks, max_requests, timeout, package))
        return {"ok": True, "requests": 1}

    def start_session(self, package, mode="spawn", scripts=None, auto_start_server=True):
        self.calls.append(("start_session", package, mode, tuple(scripts or ()), auto_start_server))
        self.frida.attached = True
        self.frida.package = package
        return {"package": package, "scripts": list(scripts or [])}

    def inject_script(self, name, source=""):
        self.calls.append(("inject_script", name))
        return {"loaded": name}


def test_auto_device_starts_avd_and_installs(monkeypatch):
    session = SimpleNamespace(
        calls=[],
        serial="",
        start_emulator=lambda avd, no_window, wipe_data, wait, timeout: session.calls.append(
            ("start_emulator", avd, no_window, wipe_data, wait, timeout)
        ) or {"serial": "emulator-5554"},
        install_app=lambda path, reinstall: session.calls.append(("install_app", path, reinstall)) or {"installed": True},
        launch_app=lambda package: session.calls.append(("launch_app", package)) or {"launched": True},
        status=lambda: {"selected_serial": "emulator-5554"},
    )
    result = AutoOps(session).device(
        avd="Pixel_API_34", apk_path="app.apk", package="com.example.app", timeout=60
    )
    assert result["ok"] is True
    assert session.calls[0] == ("start_emulator", "Pixel_API_34", False, False, True, 60)
    assert ("install_app", "app.apk", True) in session.calls
    assert ("launch_app", "com.example.app") in session.calls


def test_auto_reverse_runs_pipeline_and_summarizes(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    audit_calls = []

    def fake_audit_apk(files):
        audit_calls.append(("apk", tuple(files)))
        return {"ok": True, "findings": [{"title": "debuggable"}], "summary": {"high": 1}}

    def fake_audit_sources(package, analysis_dir, max_findings, sources_dir=""):
        audit_calls.append(("sources", package, analysis_dir, max_findings))
        return {"ok": True, "findings": [{"title": "weak hash"}], "summary": {"high": 1}}

    monkeypatch.setattr(auto_ops, "audit_apk", fake_audit_apk)
    monkeypatch.setattr(auto_ops, "audit_sources", fake_audit_sources)

    result = AutoOps(session).reverse(
        package="com.example.app",
        topics=["crypto"],
        max_findings=50,
        top=10,
    )

    assert result["ok"] is True
    assert result["package"] == "com.example.app"
    assert result["apk_audit"]["finding_count"] == 1
    assert result["source_audit"]["finding_count"] == 1
    assert result["hooks"]["scripts"][0]["topic"] == "crypto"
    assert audit_calls == [
        ("apk", (str(tmp_path / "base.apk"),)),
        ("sources", "com.example.app", str(tmp_path), 50),
    ]
    names = [call[0] for call in session.calls]
    assert names.index("analyze_apk") < names.index("hook_generate")
    hook_call = next(call for call in session.calls if call[0] == "hook_generate")
    assert hook_call[-1] == str(tmp_path / "jadx")


def test_auto_reverse_keeps_primary_result_when_optional_audit_fails(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    monkeypatch.setattr(auto_ops, "audit_apk", lambda files: (_ for _ in ()).throw(RuntimeError("bad apk")))
    monkeypatch.setattr(auto_ops, "audit_sources", lambda package, analysis_dir, max_findings, sources_dir="": {"ok": True, "findings": []})

    result = AutoOps(session).reverse(package="com.example.app", top=5)

    assert result["ok"] is False
    assert "APK 审计失败: bad apk" in result["errors"]
    assert result["decompile"]["decompiled_dir"]
    assert result["hooks"]["scripts"]


def test_auto_capture_collects_and_exports(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    monkeypatch.setattr(auto_ops, "audit_traffic", lambda records: {"ok": True, "findings": [{"title": "cleartext"}], "summary": {}})

    result = AutoOps(session).capture(
        "com.example.app", wait_seconds=0, limit=10, save_har=True, scan=False
    )

    assert result["ok"] is True
    assert result["proxy"]["active"] is True
    assert result["capture"]["cursor"] == 1
    assert result["surface"]["count"] == 1
    assert result["traffic_audit"]["finding_count"] == 1
    assert result["har"]["path"].endswith("capture.har")
    assert result["scan"] is None
    calls = {call[0]: call for call in session.calls}
    assert calls["capture_poll"][1:] == (0, 10)
    assert calls["api_surface"][2] == "proxy"
    assert calls["proxy_export_har"][1].endswith(os.path.join("com.example.app", "capture.har"))


def test_auto_capture_probes_only_when_requested(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    monkeypatch.setattr(auto_ops, "audit_traffic", lambda records: {"ok": True, "findings": []})

    result = AutoOps(session).capture(
        "com.example.app", wait_seconds=0, save_har=False, scan=True, checks=["cors"], max_requests=2
    )

    assert result["scan"]["ok"] is True
    assert any(call[0] == "api_scan" for call in session.calls)


def test_auto_reverse_reports_analysis_errors(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    original = session.analyze_apk

    def analyze(**kwargs):
        result = original(**kwargs)
        result["errors"] = ["jadx failed"]
        result["decompiled_dir"] = ""
        return result

    monkeypatch.setattr(session, "analyze_apk", analyze)
    monkeypatch.setattr(auto_ops, "audit_apk", lambda files: {"ok": True, "findings": []})

    result = AutoOps(session).reverse(package="com.example.app", top=5)

    assert result["ok"] is False
    assert "主分析: jadx failed" in result["errors"]
    assert "未生成反编译源码，跳过源码审计与 Hook 生成" in result["errors"]


def test_auto_capture_reports_ssl_bypass_failure(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    monkeypatch.setattr(auto_ops, "audit_traffic", lambda records: {"ok": True, "findings": []})
    monkeypatch.setattr(
        session,
        "proxy_start",
        lambda *args, **kwargs: {"active": True, "frida": {"error": "no root"}},
    )

    result = AutoOps(session).capture("com.example.app", wait_seconds=0, save_har=False)

    assert result["ok"] is False
    assert "SSL 绕过注入失败: no root" in result["errors"]


def test_auto_capture_launches_before_attach(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    monkeypatch.setattr(auto_ops, "audit_traffic", lambda records: {"ok": True, "findings": []})
    result = AutoOps(session).capture(
        "com.example.app", mode="attach", wait_seconds=0, save_har=False
    )
    assert result["ok"] is True
    names = [call[0] for call in session.calls]
    assert names.index("launch_app") < names.index("proxy_start")


def test_auto_hook_maps_scenario_and_starts_session(tmp_path):
    session = FakeSession(tmp_path)
    result = AutoOps(session).hook("com.example.app", scenario="crypto", load=True)

    assert result["ok"] is True
    assert result["topics"] == ["crypto"]
    assert result["loaded"] == ["gen_com.example.app_crypto.js"]
    assert any(call[0] == "start_session" and call[3] == ("gen_com.example.app_crypto.js",) for call in session.calls)


def test_auto_hook_injects_into_matching_session(tmp_path):
    session = FakeSession(tmp_path)
    session.frida.attached = True
    session.frida.package = "com.example.app"

    result = AutoOps(session).hook("com.example.app", scenario="crypto", load=True)

    assert result["ok"] is True
    assert ("inject_script", "gen_com.example.app_crypto.js") in session.calls
    assert not any(call[0] == "start_session" for call in session.calls)


def test_auto_reverse_rejects_traversal_package_even_with_apk_path(tmp_path):
    session = FakeSession(tmp_path)
    with pytest.raises(AutomationError):
        AutoOps(session).reverse(package="../escaped", apk_path="/tmp/app.apk")
    assert not session.calls


def test_auto_api_recon_rejects_traversal_package_with_apk_path(tmp_path):
    session = FakeSession(tmp_path)
    with pytest.raises(AutomationError):
        AutoOps(session).api_recon(package="../escaped", apk_path="/tmp/app.apk")
    assert not session.calls


def test_auto_capture_launches_when_spawn_fails(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    monkeypatch.setattr(auto_ops, "audit_traffic", lambda records: {"ok": True, "findings": []})
    monkeypatch.setattr(
        session,
        "proxy_start",
        lambda *args, **kwargs: {"active": True, "frida": {"error": "no root"}},
    )
    AutoOps(session).capture(
        "com.example.app", wait_seconds=0, save_har=False, launch=True
    )
    assert any(call[0] == "launch_app" and call[1] == "com.example.app" for call in session.calls)


def test_auto_capture_does_not_relaunch_healthy_spawn(monkeypatch, tmp_path):
    session = FakeSession(tmp_path)
    monkeypatch.setattr(auto_ops, "audit_traffic", lambda records: {"ok": True, "findings": []})
    AutoOps(session).capture(
        "com.example.app", wait_seconds=0, save_har=False, launch=True
    )
    assert not any(call[0] == "launch_app" for call in session.calls)


def test_session_analyze_apk_rejects_unsafe_package(tmp_path):
    session = AutomationSession(analysis_dir=str(tmp_path / "analysis"))
    with pytest.raises(AutomationError):
        session.analyze_apk(package="../escaped", apk_path="/does/not/exist.apk", use_jadx=False)
