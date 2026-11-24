import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.automation import (
    AutomationError,
    AutomationSession,
    EventBuffer,
    _asset_for_abi,
    deploy_frida_server,
    frida_server_assets,
)
from src.adb import AdbError


def test_event_buffer_cursor_and_limit():
    buffer = EventBuffer(maxlen=5)
    for index in range(4):
        buffer.add({"kind": "http", "index": index})
    first = buffer.poll(0, 2)
    assert first["returned"] == 2
    assert first["remaining"] == 2
    assert first["cursor"] == 4
    assert [event["index"] for event in first["events"]] == [0, 1]

    second = buffer.poll(first["cursor"], 10)
    assert second["events"] == []
    assert second["returned"] == 0
    assert second["cursor"] == 4


def test_event_buffer_bounded_and_clear():
    buffer = EventBuffer(maxlen=2)
    buffer.add({"kind": "a"})
    buffer.add({"kind": "b"})
    buffer.add({"kind": "c"})
    assert buffer.size == 2
    assert [event["kind"] for event in buffer.poll(0)["events"]] == ["b", "c"]
    buffer.clear()
    assert buffer.size == 0


def test_frida_assets_and_abi_mapping():
    assets = frida_server_assets()
    assert assets
    assert any(item["abi"] == "x86_64" for item in assets)
    assert any(item["abi"] == "arm64" for item in assets)
    selected = _asset_for_abi("x86_64")
    assert selected and selected.endswith(".xz")
    assert _asset_for_abi("arm64-v8a") and _asset_for_abi("arm64-v8a").endswith("arm64.xz")
    assert _asset_for_abi("mips") is None


class _NoRootAdb:
    adb_path = sys.executable
    serial = "serial"

    def __init__(self):
        self.pushed = False

    def frida_server(self):
        return False, "frida-server 未运行"

    def getprop(self, name):
        return "arm64-v8a"

    def run(self, *args, timeout=None):
        raise AdbError("adbd cannot run as root in production builds")

    def shell(self, command, timeout=None):
        if command == "id":
            return "uid=2000(shell)"
        raise AdbError("su: inaccessible or not found")

    def push(self, local, remote, timeout=300):
        self.pushed = True
        raise AssertionError("must not push without root")


def test_frida_deploy_rejects_unrooted_device():
    adb = _NoRootAdb()
    with pytest.raises(AutomationError, match="设备未 root"):
        deploy_frida_server(adb)
    assert adb.pushed is False


class _RootAdb:
    adb_path = sys.executable
    serial = "serial"

    def __init__(self):
        self.started = False
        self.commands = []
        self.pushed = b""
        self.remote = ""

    def frida_server(self):
        return self.started, "frida-server 运行中" if self.started else "frida-server 未运行"

    def getprop(self, name):
        return "arm64-v8a"

    def run(self, *args, timeout=None):
        return "restarting adbd as root"

    def shell(self, command, timeout=None):
        self.commands.append(command)
        if command == "id":
            return "uid=0(root)"
        if "frida-server >/dev/null 2>&1 &" in command:
            self.started = True
        return ""

    def push(self, local, remote, timeout=300):
        with open(local, "rb") as handle:
            self.pushed = handle.read()
        self.remote = remote


def test_frida_deploy_extracts_pushes_and_starts(monkeypatch, tmp_path):
    import lzma

    import src.automation as automation

    asset = tmp_path / "frida-server-test.xz"
    with lzma.open(asset, "wb") as handle:
        handle.write(b"fake-frida-server")
    monkeypatch.setattr(automation, "BASE_DIR", str(tmp_path))
    monkeypatch.setattr(automation, "_asset_for_abi", lambda abi: str(asset))
    adb = _RootAdb()
    result = deploy_frida_server(adb)
    assert result["started"] is True
    assert result["root"] == "root"
    assert adb.pushed == b"fake-frida-server"
    assert adb.remote == "/data/local/tmp/frida-server"
    assert "chmod 755 /data/local/tmp/frida-server" in adb.commands


def test_status_without_device_is_safe(tmp_path):
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path))
    try:
        status = session.status()
        assert status["name"] == "app-kai"
        assert status["version"] == "1.1.0"
        assert status["adb_path"] == sys.executable
        assert isinstance(status["devices"], list)
        assert isinstance(status["frida_server_assets"], list)
        assert status["capture_events"] == 0
        assert status["selected_serial"] == ""
    finally:
        session.close()


def test_hooks_and_capture_are_available(tmp_path):
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path))
    try:
        hooks = session.hooks()
        names = {item["filename"] for item in hooks["hooks"]}
        assert "http_trace.js" in names
        assert "universal_ssl_bypass.js" in names
        poll = session.capture_poll()
        assert poll["events"] == []
        assert poll["active"] is False
    finally:
        session.close()


def test_invalid_package_rejected(tmp_path):
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path))
    try:
        with pytest.raises(Exception):
            session.app_details("../../bad package")
        with pytest.raises(Exception):
            session.pull_apks("")
    finally:
        session.close()


class _FakeDevice:
    def __init__(self, serial, state="device"):
        self.serial = serial
        self.state = state

    @property
    def online(self):
        return self.state == "device"


def _patch_devices(monkeypatch, devices):
    import src.automation as automation

    class FakeAdb:
        def __init__(self, path, serial=""):
            self.path = path
            self.serial = serial

        def devices(self):
            return devices

        def getprop(self, name):
            return "1" if name == "sys.boot_completed" else ""

        def device_summary(self):
            return {"model": "Pixel", "android": "14", "abi": "x86_64"}

    monkeypatch.setattr(automation, "Adb", FakeAdb)
    return automation


def test_wait_emulator_uses_requested_serial_not_first(monkeypatch, tmp_path):
    automation = _patch_devices(
        monkeypatch,
        [_FakeDevice("emulator-5554"), _FakeDevice("emulator-5556")],
    )
    seen = []
    monkeypatch.setattr(
        automation,
        "emulator_avd_name",
        lambda adb: seen.append(adb.serial) or "app-kai-api34",
    )
    session = AutomationSession(adb_path="adb", analysis_dir=str(tmp_path))
    try:
        result = session.wait_emulator(
            timeout=10, serial="emulator-5556", avd="app-kai-api34"
        )
        assert result["serial"] == "emulator-5556"
        assert result["booted"] is True
        assert seen == ["emulator-5556"]
        assert session.serial == "emulator-5556"
    finally:
        session.close()


def test_wait_emulator_rejects_wrong_avd(monkeypatch, tmp_path):
    automation = _patch_devices(monkeypatch, [_FakeDevice("emulator-5556")])
    monkeypatch.setattr(automation, "emulator_avd_name", lambda adb: "other-avd")
    session = AutomationSession(adb_path="adb", analysis_dir=str(tmp_path))
    try:
        with pytest.raises(Exception) as exc:
            session.wait_emulator(
                timeout=10, serial="emulator-5556", avd="app-kai-api34"
            )
        assert "other-avd" in str(exc.value)
        assert "app-kai-api34" in str(exc.value)
    finally:
        session.close()


def test_wait_emulator_fails_when_started_process_exits(monkeypatch, tmp_path):
    automation = _patch_devices(monkeypatch, [])

    class DeadProc:
        def poll(self):
            return 2

    session = AutomationSession(adb_path="adb", analysis_dir=str(tmp_path))
    try:
        session._emulator_proc = DeadProc()
        session._emulator_serial = "emulator-5558"
        session._emulator_log_path = str(tmp_path / "emulator.log")
        with pytest.raises(Exception) as exc:
            session.wait_emulator(timeout=10, serial="emulator-5558")
        assert "code 2" in str(exc.value)
    finally:
        session.close()
