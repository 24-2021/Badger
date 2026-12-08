import json
import os
import sys
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

import gui  # noqa: E402
from src.adb import Device, PackageInfo  # noqa: E402


def test_main_window_builds_all_pages(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        assert window.windowTitle().startswith("Badger")
        assert not any(
            label.text() == "Frida + ADB" for label in window.findChildren(gui.QLabel)
        )
        assert window._stack.count() == len(gui.MENU) == 12
        for key, _symbol, _label in gui.MENU:
            window._show(key)
            assert window._stack.currentWidget() is not None
            assert window._page_map[key] is not None
        assert window._btn_install_cert_page is not None
        assert not hasattr(window, "_adbspy")
        assert window._adbspy_badge.text() == "○ 未选择设备"
        assert window._adbspy_tabs.count() == 3
        assert window._adbspy_device_combo.count() == 1
        assert window._adbspy_cmd_output.isReadOnly()
        assert window._adbspy_term_view.isEnabled()
        assert window._adbspy_term_view.terminal_size()[0] >= 4
        assert window._adbspy_file_table.columnCount() == 4
        window._show("adbspy")
        assert window._stack.currentWidget() is window._stack.widget(window._page_map["adbspy"])
        window._adbspy_files_loaded(
            "total 8\n"
            "drwxr-xr-x 2 root root 4096 2026-01-02 03:04 Download\n"
            "-rw-r--r-- 1 root root 123 2026-01-02 03:04 hello.txt\n"
        )
        assert window._adbspy_file_table.rowCount() == 2
        assert window._adbspy_file_table.item(0, 0).text() == "Download/"
        assert window._adbspy_file_table.item(0, 0).data(
            Qt.ItemDataRole.UserRole
        )["is_dir"]
        assert window._adbspy_file_table.item(1, 1).text() == "123 B"
        assert window._btn_proxy_ca_install is not None
        assert window._btn_proxy_ca_export is not None
        assert window._proxy_bypass is not None
        assert window._upstream_proxy_enabled is not None
        assert not window._upstream_proxy_enabled.isChecked()
        assert not window._upstream_proxy_host.isEnabled()
        assert not window._upstream_proxy_port.isEnabled()
        assert window._upstream_proxy_host.text() == "127.0.0.1"
        assert window._upstream_proxy_port.text() == "8080"
        window._upstream_proxy_enabled.setChecked(True)
        assert window._upstream_proxy_host.isEnabled()
        assert window._upstream_proxy_port.isEnabled()
        window._upstream_proxy_enabled.setChecked(False)
        assert window._proxy_ca_state.text() == "CA: 未生成"
        window._on_http(
            {
                "kind": "http",
                "source": "proxy",
                "time": "00:00:00",
                "method": "CONNECT",
                "url": "https://example.com:443/",
                "status": 0,
                "ms": 0,
                "error": "TLS handshake failed",
            }
        )
        window._show("capture")
        assert window._capture_table.item(0, 3).text() == "ERR"
        assert "TLS handshake failed" in window._format_capture(window._captures[0])
        window._on_http(
            {
                "kind": "http",
                "source": "proxy",
                "method": "POST",
                "url": "https://api.example.com/v1/login?x=1",
                "status": 201,
                "ms": 12,
                "req_version": "HTTP/1.1",
                "req_target": "/v1/login?x=1",
                "req_headers": "Host: api.example.com\r\nContent-Type: application/json",
                "req_body": '{"user":"alice"}',
                "resp_version": "HTTP/1.1",
                "resp_reason": "Created",
                "resp_headers": "Content-Type: application/json",
                "resp_body": '{"ok":true}',
            }
        )
        detail = window._format_capture(window._captures[0])
        assert "── 请求包（Burp 风格） ──" in detail
        assert "POST /v1/login?x=1 HTTP/1.1" in detail
        assert "── 响应包（Burp 风格） ──" in detail
        assert "HTTP/1.1 201 Created" in detail
        assert "── 字段详情 ──" in detail
        assert "请求头:" in detail
        assert "Host: api.example.com" in detail
        assert "请求正文 / 请求体:" in detail
        assert '{"user":"alice"}' in detail
        assert "响应头:" in detail
        assert "响应正文 / 响应体:" in detail
        assert '{"ok":true}' in detail
        packet = window._raw_http_packet(
            {
                "method": "GET",
                "url": "http://api.example.com/v1/items?a=1",
                "req_version": "HTTP/1.1",
                "req_target": "http://api.example.com/v1/items?a=1",
                "req_headers": "Proxy-Connection: keep-alive\r\nAccept: application/json",
            }
        )
        assert packet.startswith(
            "GET /v1/items?a=1 HTTP/1.1\nHost: api.example.com\nAccept: application/json"
        )
        assert "Proxy-Connection" not in packet
        assert window._avd_combo is not None
        assert window._btn_dex_decompile.text() == "反编译脱壳 DEX"
        assert "jadx/sources" in window._btn_dex_decompile.toolTip()
        assert not window._btn_save_source.isEnabled()
        assert "mcp_server.py" in window._mcp_cmd.text()
        assert "mcp_server.py" in window._mcp_command()
        config = json.loads(window._mcp_client_config())
        assert config["mcpServers"]["badger"]["args"][0].endswith("mcp_server.py")

        window._show("hook")
        assert window._btn_select_all_hooks is not None
        assert window._btn_select_none_hooks is not None
        assert window._hooks
        window._set_all_auto(True)
        assert len(window._auto_hooks) == len(window._hooks)
        for auto_item, _status_item in window._hook_rows.values():
            assert auto_item.checkState() == gui.Qt.CheckState.Checked
        window._set_all_auto(False)
        assert window._auto_hooks == set()
        for auto_item, _status_item in window._hook_rows.values():
            assert auto_item.checkState() == gui.Qt.CheckState.Unchecked

        window._log_add("info", "smoke test", "Test")
        window._tick()
        assert "smoke test" in window._log_view.toPlainText()

        old_theme = window._theme_name
        window._toggle_theme()
        assert window._theme_name != old_theme
        assert window._theme_name in gui.THEMES
    finally:
        window.close()
        app.processEvents()


def test_crypto_dialog_prefills_and_decrypts(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        encrypted = gui.transform_payload(
            "hello crypto",
            "encrypt",
            "AES",
            "CBC",
            "pkcs7",
            key="1234567890123456",
            iv="abcdefghijklmnop",
            input_format="text",
            output_format="base64",
        )
        assert encrypted["ok"] is True, encrypted
        record = {
            "method": "POST",
            "url": "https://api.example.com/v1/login",
            "status": 200,
            "reason": "OK",
            "req_headers": "Content-Type: application/json",
            "req_body": json.dumps({"data": encrypted["output"]}),
            "resp_headers": "Content-Type: application/json",
            "resp_body": json.dumps({"data": encrypted["output"]}),
        }
        window._on_http(record)
        summary = window._capture_crypto_summary(window._captures[0])
        assert "疑似" in summary
        window._handle_event(
            {
                "kind": "crypto",
                "op": "Cipher.doFinal",
                "algorithm": "AES/CBC/PKCS5Padding",
                "key_hex": "31323334353637383930313233343536",
                "iv_hex": "6162636465666768696a6b6c6d6e6f70",
            }
        )
        assert window._crypto_events
        assert "Cipher.doFinal" in window._log_view.toPlainText()

        dialog = gui.CryptoDialog(window, record, window._crypto_events)
        try:
            assert dialog.target_combo.currentText() == "响应体"
            assert "疑似" in dialog.analysis_view.toPlainText()
            dialog._fill_event_key()
            assert dialog.key_input.text().startswith("hex:")
            assert dialog.algorithm_combo.currentText() == "AES"
            assert dialog.mode_combo.currentText() == "CBC"
            dialog.action_combo.setCurrentText("解密")
            dialog.input_view.setPlainText(encrypted["output"])
            dialog.input_format_combo.setCurrentText("base64")
            dialog._run()
            assert "hello crypto" in dialog.output_view.toPlainText()
            assert "完成" in dialog.status_label.text()
        finally:
            dialog.close()
    finally:
        window.close()
        app.processEvents()


def test_crypto_dialog_auto_matches_and_decrypts_response(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        key_hex = "31323334353637383930313233343536"
        iv_hex = "6162636465666768696a6b6c6d6e6f70"
        encrypted = gui.transform_payload(
            "hello auto match",
            "encrypt",
            "AES",
            "CBC",
            "pkcs7",
            key=key_hex,
            key_format="hex",
            iv=iv_hex,
            iv_format="hex",
            input_format="text",
            output_format="base64",
        )
        assert encrypted["ok"] is True, encrypted
        record = {
            "method": "GET",
            "url": "https://api.example.com/v1/profile",
            "status": 200,
            "reason": "OK",
            "resp_headers": "Content-Type: application/json",
            "resp_body": json.dumps({"data": encrypted["output"]}),
        }
        window._on_http(record)
        window._handle_event(
            {
                "kind": "crypto",
                "op": "Cipher.doFinal",
                "opmode": "ENCRYPT",
                "algorithm": "AES/CBC/PKCS5Padding",
                "key_hex": key_hex,
                "iv_hex": iv_hex,
                "output_hex": encrypted["hex"],
            }
        )
        dialog = gui.CryptoDialog(window, record, window._crypto_events)
        try:
            assert dialog.target_combo.currentText() == "响应体"
            dialog._auto_match()
            assert "hello auto match" in dialog.output_view.toPlainText()
            assert "自动匹配" in dialog.status_label.text()
        finally:
            dialog.close()
    finally:
        window.close()
        app.processEvents()


def test_app_table_shows_install_times_and_sorts_by_semantic_value(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        window._packages = [
            PackageInfo(
                "com.zeta",
                version_code=9,
                version_name="1.0",
                install_time="2024-03-01 10:00:00",
                last_update="2023-12-01 09:00:00",
            ),
            PackageInfo(
                "com.alpha",
                version_code=10,
                version_name="2.0",
                install_time="2023-01-01 10:00:00",
                last_update="2024-05-01 09:00:00",
            ),
            PackageInfo(
                "com.mid",
                version_code=2,
                version_name="0.9",
                install_time="2022-01-01 10:00:00",
                last_update="2024-01-01 09:00:00",
                system=True,
            ),
        ]
        window._render_apps()
        assert window._app_table.columnCount() == 6
        headers = [
            window._app_table.horizontalHeaderItem(column).text() for column in range(6)
        ]
        assert headers == ["包名", "版本", "类型", "首次安装", "最近更新", "APK 路径"]
        by_package = {
            window._app_table.item(row, 0).text(): window._app_table.item(row, 3).text()
            for row in range(window._app_table.rowCount())
        }
        assert by_package["com.alpha"] == "2023-01-01 10:00"

        window._app_table.sortItems(1, Qt.SortOrder.AscendingOrder)
        versions = [window._app_table.item(row, 0).text() for row in range(3)]
        assert versions == ["com.mid", "com.zeta", "com.alpha"]

        window._app_table.sortItems(3, Qt.SortOrder.DescendingOrder)
        installs = [window._app_table.item(row, 0).text() for row in range(3)]
        assert installs == ["com.zeta", "com.alpha", "com.mid"]

        window._app_table.selectRow(0)
        assert window._selected_app_package() == "com.zeta"
        window._render_apps()
        assert window._selected_app_package() == "com.zeta"
        assert window._app_table.item(0, 0).text() == "com.zeta"
    finally:
        window.close()
        app.processEvents()


class _FakeAuditSession:
    def __init__(self, result_path):
        self.result_path = result_path
        self.host_calls = []
        self.scan_args = None
        self.endpoint = {
            "key": "GET https://api.example.com/api/users/{id}",
            "method": "GET",
            "host": "api.example.com",
            "path": "/api/users/7",
            "path_template": "/api/users/{id}",
            "count": 2,
            "sample_id": 9,
            "statuses": [200],
            "auth_headers": ["authorization"],
            "query_keys": ["page"],
            "body_keys": [],
            "hints": ["路径含对象编号：IDOR / 越权测试"],
            "sample_url": "https://api.example.com/api/users/7?page=1",
        }

    def api_surface(self, host="", limit=200):
        self.host_calls.append(host)
        endpoints = [self.endpoint] if host in ("", "api.example.com") else []
        return {
            "total": len(endpoints),
            "records": 2,
            "hosts": [{"host": "api.example.com", "requests": 2}],
            "endpoints": endpoints,
        }

    def api_scan(self, **kwargs):
        self.scan_args = kwargs
        return {
            "ok": True,
            "findings": [
                {
                    "severity": "high",
                    "check": "unauth",
                    "title": "去除鉴权头后仍返回成功",
                    "endpoint": "GET https://api.example.com/api/users/{id}",
                    "evidence": "原状态 200 / 去鉴权后 200",
                    "recommendation": "服务端校验登录态与对象归属",
                    "request": {"method": "GET"},
                    "response": {"status": 200},
                }
            ],
            "summary": {"total": 1, "high": 1, "medium": 0, "low": 0, "info": 0},
            "requests": 2,
            "truncated": False,
            "path": str(self.result_path),
        }


def test_server_audit_dialog_scans_selected_endpoint(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    fake = _FakeAuditSession(tmp_path / "server_findings.json")
    try:
        window._device_timer.stop()
        dialog = gui.ApiAuditDialog(window, fake, "com.demo.app")
        try:
            assert dialog._endpoint_table.rowCount() == 1
            assert dialog._endpoint_table.columnCount() == 8
            assert dialog._host_combo.count() == 2
            assert "1 个接口" in dialog._summary.text()
            dialog._host_combo.setCurrentIndex(1)
            app.processEvents()
            assert fake.host_calls[-1] == "api.example.com"

            dialog._endpoint_table.selectRow(0)
            dialog._scan(True)
            deadline = time.time() + 3
            while dialog._busy and time.time() < deadline:
                app.processEvents()
                QTest.qWait(10)
            assert not dialog._busy
            assert fake.scan_args is not None
            assert fake.scan_args["ids"] == [9]
            assert fake.scan_args["package"] == "com.demo.app"
            assert fake.scan_args["checks"] == [
                "errors",
                "unauth",
                "idor",
                "cors",
                "methods",
            ]
            assert dialog._findings_table.rowCount() == 1
            assert dialog._findings_table.item(0, 0).text() == "HIGH"
            assert "完成" in dialog._status.text()
            assert "server_findings.json" in dialog._status.text()
        finally:
            dialog.close()
    finally:
        window.close()
        app.processEvents()


def test_save_source_button_requires_decompiled_output(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        jadx = tmp_path / "jadx"
        jadx.mkdir()
        assert not window._btn_save_source.isEnabled()

        window._analysis_result = gui.AnalysisResult(package="com.example", decompiled_dir=str(jadx))
        window._update_buttons()
        assert window._btn_save_source.isEnabled()

        window._busy.add("save_source")
        window._update_buttons()
        assert not window._btn_save_source.isEnabled()
        window._busy.discard("save_source")
        window._update_buttons()

        window._handle_event({
            "kind": "source_saved",
            "destination": str(tmp_path / "com.example-sources"),
            "stats": {"files": 12, "java_files": 10, "bytes": 2 * 1024 * 1024},
        })
        assert "源码已保存" in window._log_view.toPlainText()
        assert "10 个 .java" in window._log_view.toPlainText()

        window._handle_event({"kind": "source_save_failed", "message": "磁盘已满"})
        assert "保存源码失败" in window._log_view.toPlainText()
    finally:
        window.close()
        app.processEvents()


def test_offline_device_disables_actions_and_selection_is_consistent(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    monkeypatch.setattr(gui.App, "_refresh_device_info", lambda self: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        window._on_devices({"devices": [Device("emulator-5554", "offline")]})
        assert window._serial == ""
        assert window._device_online is False
        assert window._device_combo.currentData()["serial"] == ""
        assert "无在线设备" in window._device_info_lbl.text()
        assert "无在线设备" in window._status_rows["adb"].text()
        assert "离线模拟器" in window._log_view.toPlainText()
        assert not window._btn_start.isEnabled()
        assert not window._btn_load_packages.isEnabled()
        assert not window._btn_frida_server.isEnabled()
        assert not window._btn_install_cert.isEnabled()
        assert not window._btn_install_cert_page.isEnabled()
        assert "请先" in window._cert_page_status.text()

        window._on_devices({"devices": [Device("e95f450b", "device", model="OnePlus")]})
        assert window._serial == "e95f450b"
        assert window._device_online is True
        assert window._device_combo.currentData()["serial"] == "e95f450b"
        assert window._btn_start.isEnabled()
        assert window._btn_load_packages.isEnabled()
        assert window._btn_frida_server.isEnabled()
        assert window._btn_install_cert.isEnabled()
        assert window._btn_install_cert_page.isEnabled()
        assert "设备在线" in window._cert_page_status.text()

        window._busy.add("frida_server")
        window._update_buttons()
        assert not window._btn_frida_server.isEnabled()
        assert not window._btn_start.isEnabled()
        window._busy.discard("frida_server")
        window._update_buttons()

        window._busy.add("cert_install")
        window._update_buttons()
        assert not window._btn_install_cert.isEnabled()
        assert not window._btn_install_cert_page.isEnabled()
        assert window._btn_install_cert.text() == "安装中…"
        assert window._btn_install_cert_page.text() == "安装中…"
        window._busy.discard("cert_install")
        window._update_buttons()
        assert window._btn_install_cert.isEnabled()
        assert window._btn_install_cert_page.isEnabled()

        window._on_devices({"devices": []})
        window._on_devices({"devices": []})
        assert window._device_combo.currentText() == "未发现设备"
        assert not window._btn_start.isEnabled()
        assert window._log_view.toPlainText().count("未发现 ADB 设备") == 1

        calls = []
        monkeypatch.setattr(window, "_refresh_devices", lambda persist=True: calls.append(persist))
        window._poll_devices()
        assert calls == [False]

        window._on_devices({"devices": [Device("e95f450b", "offline")]})
        assert window._serial == ""
        assert window._device_online is False
        assert not window._btn_start.isEnabled()
        assert window._cfg["device_serial"] == "e95f450b"
    finally:
        window.close()
        app.processEvents()


def test_pending_emulator_stays_visible_next_to_online_phone(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    monkeypatch.setattr(gui.App, "_refresh_device_info", lambda self: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        window._pending_emulator_serial = "emulator-5556"
        window._on_devices({"devices": [Device("e95f450b", "device", model="OnePlus")]})
        labels = [window._device_combo.itemText(i) for i in range(window._device_combo.count())]
        assert any("emulator-5556" in label and "等待 ADB 注册" in label for label in labels)
        assert window._device_combo.currentData()["serial"] == "e95f450b"
        assert window._serial == "e95f450b"

        window._on_devices({"devices": [], "cleaned": ["emulator-5554"]})
        assert "已清理失效的模拟器连接" in window._log_view.toPlainText()
    finally:
        window.close()
        app.processEvents()


def test_newly_online_emulator_overrides_physical_selection(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    monkeypatch.setattr(gui.App, "_refresh_device_info", lambda self: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        phone = Device("e95f450b", "device", model="OnePlus")
        emulator_device = Device("emulator-5556", "device", model="sdk_gphone64_x86_64")
        window._on_devices({"devices": [phone]})
        assert window._serial == "e95f450b"

        window._on_devices({"devices": [phone, emulator_device]})
        assert window._serial == "emulator-5556"
        assert window._device_combo.currentData()["serial"] == "emulator-5556"
        assert "已自动切换设备" in window._log_view.toPlainText()

        window._on_devices({"devices": [phone, emulator_device]})
        assert window._serial == "emulator-5556"
    finally:
        window.close()
        app.processEvents()


def test_failed_adb_connect_is_not_reported_as_success(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        window._handle_event(
            {"kind": "auto_connected", "address": "127.0.0.1:1", "output": "cannot connect", "ok": False}
        )
        log = window._log_view.toPlainText()
        assert "未成功" in log
        assert "cannot connect" in log
    finally:
        window.close()
        app.processEvents()


def test_control_adb_connect_saves_address_and_selects_serial(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        calls = []

        def fake_probe(adb, targets, wait=0.0):
            calls.append((targets, wait))
            return [
                {
                    "name": targets[0]["name"],
                    "address": targets[0]["address"],
                    "ok": True,
                    "message": "connected to 127.0.0.1:5555",
                    "serial": "emulator-5554",
                }
            ]

        def fake_submit(name, fn):
            fn()
            window._tick()
            return True

        monkeypatch.setattr(gui, "probe_external_emulators", fake_probe)
        monkeypatch.setattr(window, "_submit", fake_submit)
        window._adb_connect_ent.setText("127.0.0.1:5555")
        window._connect_adb_from_control()

        assert calls == [
            ([{"name": "127.0.0.1:5555", "address": "127.0.0.1:5555", "kind": "tcp"}], 10)
        ]
        assert window._cfg["adb_connect_addr"] == "127.0.0.1:5555"
        assert window._cfg["device_serial"] == "emulator-5554"
        assert "adb connect 127.0.0.1:5555" in window._log_view.toPlainText()

        window._adb_connect_ent.setText("127.0.0.1")
        window._connect_adb_from_control()
        assert "需要包含端口" in window._log_view.toPlainText()
    finally:
        window.close()
        app.processEvents()


def test_app_refresh_stays_available_during_active_session(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    monkeypatch.setattr(gui.App, "_refresh_device_info", lambda self: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        window._on_devices({"devices": [Device("e95f450b", "device", model="OnePlus")]})
        window._session_active = True
        window._update_buttons()
        assert window._btn_load_packages.isEnabled()
        assert window._btn_refresh_apps.isEnabled()
        assert window._btn_refresh_apps.text() == "刷新列表"

        window._busy.add("apps")
        window._update_buttons()
        assert not window._btn_load_packages.isEnabled()
        assert not window._btn_refresh_apps.isEnabled()
        assert window._btn_refresh_apps.text() == "刷新中…"
        assert window._btn_load_packages.text() == "加载中…"
    finally:
        window.close()
        app.processEvents()


def test_control_load_button_forces_fresh_package_query(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    monkeypatch.setattr(gui.App, "_refresh_device_info", lambda self: None)
    calls = []
    monkeypatch.setattr(
        gui.App, "_load_packages", lambda self, force=False: calls.append(force)
    )
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        window._on_devices({"devices": [Device("e95f450b", "device", model="OnePlus")]})
        window._btn_load_packages.click()
        assert calls == [True]
    finally:
        window.close()
        app.processEvents()


def test_install_local_avd_runs_in_app_and_streams_logs(monkeypatch, tmp_path):
    """The button must not depend on a terminal or on scripts/ being present."""
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    records = []
    monkeypatch.setattr(
        gui.App,
        "_log_add",
        lambda self, level, message, tag="Badger": records.append((level, message)),
    )

    from src import android_setup as setup_android

    seen = {}

    def fake_setup(argv):
        seen["argv"] = list(argv)
        setup_android.log("下载 JDK…")
        seen["sink_active"] = setup_android._LOG_SINK is not None
        return 0

    monkeypatch.setattr(gui, "run_android_setup", fake_setup)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        window._install_local_avd()
        deadline = time.time() + 10
        while "avd_install" in window._busy and time.time() < deadline:
            window._tick()
            app.processEvents()
            time.sleep(0.01)
        window._tick()
        assert "avd_install" not in window._busy
        assert seen["sink_active"] is True
        assert seen["argv"] == [
            "--sdk-root", os.path.join(gui.APP_DIR, "android-sdk"),
            "--avd-home", os.path.join(gui.APP_DIR, "android-avd"),
        ]
        messages = [message for _level, message in records]
        assert any("下载 JDK" in message for message in messages)
        assert any("已就绪" in message for message in messages)
        assert setup_android._LOG_SINK is None
    finally:
        window.close()
        app.processEvents()


def test_mcp_log_page_tails_the_activity_file(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        log_path = tmp_path / "mcp.log"
        window._mcp_activity_path = str(log_path)
        window._mcp_console.clear_all()
        window._mcp_console_offset = 0
        window._mcp_console_pending = ""

        log_path.write_text(
            "[mcp] initialize pytest 1 protocol=2024-11-05\n"
            "[mcp] -> system_status {}\n"
            "[mcp] <- system_status ok 4ms 132B\n",
            encoding="utf-8",
        )
        window._pump_mcp_console()
        text = window._mcp_console.records_text()
        assert "initialize pytest 1" in text
        assert "system_status ok 4ms 132B" in text
        assert "[mcp]" not in text

        window._pump_mcp_console()
        assert window._mcp_console.records_text() == text

        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write("Traceback (most recent call last):\n")
        window._pump_mcp_console()
        assert "Traceback" in window._mcp_console.records_text()
        assert window._mcp_console._records[-1][1] == "error"

        # Rotation rewrote the file; the shorter version must be read again.
        log_path.write_text("[mcp] initialize cline 2\n", encoding="utf-8")
        window._pump_mcp_console()
        assert "initialize cline 2" in window._mcp_console.records_text()
    finally:
        window.close()
        app.processEvents()


def test_mcp_log_page_has_its_own_nav_entry_after_run_logs(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        page_ids = [page_id for page_id, _symbol, _text in gui.MENU]
        assert page_ids.index("mcp") == page_ids.index("logs") + 1
        assert window._page_map["mcp"] == window._page_map["logs"] + 1
        assert window._authors_label.text() == "by 24 & 0xAmoxicillin"
        assert window._auto_log_hint.text().startswith("调用记录见左侧")

        window._show("mcp")
        page = window._mcp_console.parentWidget()
        assert window._stack.widget(window._page_map["mcp"]) is page
        assert window._mcp_console.isVisibleTo(page)
        # The MCP card on the AI page no longer hosts the log view.
        assert page is not window._auto_tools.parentWidget()
    finally:
        window.close()
        app.processEvents()


def test_capture_proxy_button_switches_to_red_stop(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        window._show("capture")
        button = window._btn_proxy_toggle
        assert button.text() == "开始代理"
        assert button.property("class") == "primary"

        window._on_proxy_result(
            {
                "scope": "proxy_start",
                "result": {
                    "active": True,
                    "ca": {},
                    "proxy": {"address": "127.0.0.1:8899", "upstream_proxy": {}},
                },
            }
        )
        assert window._proxy_running is True
        assert button.text() == "停止代理"
        assert button.property("class") == "danger"

        calls = []
        monkeypatch.setattr(window, "_proxy_stop", lambda: calls.append("stop"))
        button.click()
        assert calls == ["stop"]

        window._on_proxy_result({"scope": "proxy_stop", "result": {"active": False, "ca": {}}})
        assert window._proxy_running is False
        assert button.text() == "开始代理"
        assert button.property("class") == "primary"

        monkeypatch.setattr(window, "_proxy_start", lambda: calls.append("start"))
        button.click()
        assert calls == ["stop", "start"]
    finally:
        window.close()
        app.processEvents()


def test_close_stops_proxy_and_debugging(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    window._device_timer.stop()
    calls = []

    class FakeSession:
        def proxy_stop(self):
            calls.append("proxy_stop")
            raise RuntimeError("device already gone")

        def close(self):
            calls.append("session_close")

    monkeypatch.setattr(window._frida, "stop", lambda: calls.append("frida_stop"))
    window._api_session = FakeSession()
    window._proxy_running = True
    window.close()
    app.processEvents()
    assert calls == ["proxy_stop", "session_close", "frida_stop"]
    assert window._proxy_running is False
    assert window._shutdown_done is True


def test_hook_auto_cell_toggles_from_any_point(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        window._device_timer.stop()
        window._show("hook")
        window._set_all_auto(False)
        item = window._hook_table.item(0, 0)
        name = item.data(gui.Qt.ItemDataRole.UserRole)
        rect = window._hook_table.visualItemRect(item)

        QTest.mouseClick(
            window._hook_table.viewport(),
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            rect.center(),
        )
        app.processEvents()
        assert item.checkState() == Qt.CheckState.Checked
        assert name in window._auto_hooks

        QTest.mouseClick(
            window._hook_table.viewport(),
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
            rect.center(),
        )
        app.processEvents()
        assert item.checkState() == Qt.CheckState.Unchecked
        assert name not in window._auto_hooks
    finally:
        window.close()
        app.processEvents()


def test_adb_file_editor_tracks_dirty_and_saves():
    app = QApplication.instance() or QApplication([])
    saves = []
    dialog = gui.AdbFileEditorDialog("/sdcard/hello.txt", "hello", saves.append)
    try:
        assert not dialog.is_dirty()
        assert not dialog.save_btn.isEnabled()
        assert dialog.state_label.text() == "无修改"

        dialog.editor.setPlainText("hello world")
        assert dialog.is_dirty()
        assert dialog.save_btn.isEnabled()
        assert dialog.state_label.text() == "已修改"

        dialog.save()
        assert saves == ["hello world"]
        assert dialog.editor.isReadOnly()
        assert not dialog.save_btn.isEnabled()
        assert dialog.state_label.text() == "保存中…"

        dialog.cancel_save()
        assert not dialog.editor.isReadOnly()
        assert dialog.is_dirty()
        assert dialog.state_label.text() == "保存已取消"

        dialog.save()
        assert saves == ["hello world", "hello world"]
        dialog.save_ok("hello world")
        assert not dialog.is_dirty()
        assert not dialog.editor.isReadOnly()
        assert dialog.save_btn.isEnabled() is False
        assert dialog.state_label.text() == "已保存到设备"
    finally:
        dialog.deleteLater()
        app.processEvents()
