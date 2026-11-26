import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import src.emulator as emulator


def test_find_emulator_explicit_path(tmp_path):
    exe = tmp_path / ("emulator.exe" if sys.platform == "win32" else "emulator")
    exe.write_text("", encoding="utf-8")
    assert emulator.find_emulator(str(exe)) == str(exe)


def test_validate_avd_rejects_paths():
    with pytest.raises(emulator.EmulatorError):
        emulator.validate_avd_name("../escape")
    assert emulator.validate_avd_name("Pixel_7_API_34") == "Pixel_7_API_34"


def test_list_avds_parses_stdout(monkeypatch, tmp_path):
    exe = tmp_path / "emulator"
    exe.write_text("", encoding="utf-8")
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout=b"Pixel_7_API_34\nNexus_5X_API_30\n", stderr=b"")

    monkeypatch.setattr(emulator.subprocess, "run", fake_run)
    avds = emulator.list_avds(str(exe))
    assert avds == ["Pixel_7_API_34", "Nexus_5X_API_30"]
    assert calls and calls[0][0][1:] == ["-list-avds"]


def test_list_avds_raises_when_emulator_missing(monkeypatch):
    monkeypatch.setattr(emulator, "find_emulator", lambda explicit="": "")
    with pytest.raises(emulator.EmulatorError):
        emulator.list_avds()


def test_wait_for_boot_returns_summary(monkeypatch):
    class FakeAdb:
        serial = "emulator-5554"

        def __init__(self):
            self.calls = 0

        def getprop(self, name):
            self.calls += 1
            assert name == "sys.boot_completed"
            return "0" if self.calls == 1 else "1"

        def device_summary(self):
            return {"model": "Pixel", "android": "14", "abi": "x86_64"}

    fake = FakeAdb()
    result = emulator.wait_for_boot(fake, timeout=5)
    assert result["serial"] == "emulator-5554"
    assert result["model"] == "Pixel"
    assert fake.calls == 2


def test_project_local_sdk_candidate(monkeypatch, tmp_path):
    exe = tmp_path / "android-sdk" / "emulator" / ("emulator.exe" if sys.platform == "win32" else "emulator")
    exe.parent.mkdir(parents=True)
    exe.write_text("", encoding="utf-8")
    monkeypatch.setattr(emulator, "_project_dir", lambda: str(tmp_path))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(tmp_path / "android-sdk"))
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path / "android-sdk"))
    assert emulator.find_emulator() == str(exe)


def test_external_emulator_addresses_shape():
    values = emulator.external_emulator_addresses()
    assert values
    assert all(set(item) == {"name", "address", "kind"} for item in values)
    assert any(item["address"] == "127.0.0.1:7555" for item in values)


def test_choose_emulator_port_skips_occupied_pairs(monkeypatch):
    occupied = {5554, 5555, 5558}
    monkeypatch.setattr(emulator, "_port_is_free", lambda port: port not in occupied)
    assert emulator.choose_emulator_port() == 5556
    monkeypatch.setattr(emulator, "_port_is_free", lambda port: False)
    with pytest.raises(emulator.EmulatorError):
        emulator.choose_emulator_port()


def test_start_avd_pins_port_and_headless_gpu(monkeypatch):
    calls = []

    class FakeProc:
        def poll(self):
            return None

    def fake_popen(args, **kwargs):
        calls.append((args, kwargs))
        return FakeProc()

    monkeypatch.setattr(emulator, "find_emulator", lambda explicit="": "emulator.exe")
    monkeypatch.setattr(emulator, "choose_emulator_port", lambda: 5556)
    monkeypatch.setattr(emulator.subprocess, "Popen", fake_popen)
    info = emulator.start_avd("app-kai-api34", no_window=True)
    args = calls[0][0]
    assert args[:4] == ["emulator.exe", "-avd", "app-kai-api34", "-no-boot-anim"]
    assert args[args.index("-port") + 1] == "5556"
    assert args[args.index("-gpu") + 1] == "swiftshader_indirect"
    assert info["serial"] == "emulator-5556"
    assert info["port"] == 5556
    assert info["booted"] is False


def test_wait_for_boot_fails_when_emulator_exits(tmp_path):
    class DeadProc:
        def poll(self):
            return 3

    log = tmp_path / "emulator.log"
    log.write_text("fatal: cannot start AVD\n", encoding="utf-8")

    class FakeAdb:
        serial = "emulator-5554"

        def getprop(self, name):
            return "0"

    with pytest.raises(emulator.EmulatorError) as exc:
        emulator.wait_for_boot(
            FakeAdb(), timeout=10, process=DeadProc(), log_path=str(log)
        )
    assert "code 3" in str(exc.value)
    assert "cannot start AVD" in str(exc.value)


def test_emulator_avd_name_parses_console_output():
    class FakeAdb:
        def run(self, *args, **kwargs):
            assert args == ("emu", "avd", "name")
            return "OK\napp-kai-api34\n"

    assert emulator.emulator_avd_name(FakeAdb()) == "app-kai-api34"


def test_log_tail_limits_lines(tmp_path):
    log = tmp_path / "emulator.log"
    log.write_text("\n".join(f"line {index}" for index in range(50)), encoding="utf-8")
    tail = emulator.log_tail(str(log), lines=3)
    assert tail == "line 47\nline 48\nline 49"


def test_cleanup_stale_emulators_drops_dead_transport(monkeypatch):
    calls = []

    class FakeAdb:
        def devices(self):
            return [SimpleNamespace(serial="emulator-5554", online=False)]

        def run(self, *args, **kwargs):
            calls.append((args, kwargs))
            return "disconnected emulator-5554"

    monkeypatch.setattr(emulator, "_port_open", lambda port: False)
    assert emulator.cleanup_stale_emulators(FakeAdb()) == ["emulator-5554"]
    assert calls[0][0] == ("disconnect", "emulator-5554")


def test_cleanup_stale_emulators_keeps_booting_emulator(monkeypatch):
    calls = []

    class FakeAdb:
        def devices(self):
            return [
                SimpleNamespace(serial="emulator-5554", online=False),
                SimpleNamespace(serial="emulator-5556", online=True),
            ]

        def run(self, *args, **kwargs):
            calls.append(args)
            return ""

    monkeypatch.setattr(emulator, "_port_open", lambda port: port == 5554)
    assert emulator.cleanup_stale_emulators(FakeAdb()) == []
    assert calls == []


def test_cleanup_stale_emulators_protects_booting_serial(monkeypatch):
    calls = []

    class FakeAdb:
        def devices(self):
            return [SimpleNamespace(serial="emulator-5554", online=False)]

        def run(self, *args, **kwargs):
            calls.append(args)
            return ""

    monkeypatch.setattr(emulator, "_port_open", lambda port: False)
    assert emulator.cleanup_stale_emulators(FakeAdb(), protect=("emulator-5554",)) == []
    assert calls == []


def test_cleanup_stale_emulators_drops_dead_loopback_transport(monkeypatch):
    calls = []

    class FakeAdb:
        def devices(self):
            return [SimpleNamespace(serial="127.0.0.1:5555", online=False)]

        def run(self, *args, **kwargs):
            calls.append(args)
            return "disconnected 127.0.0.1:5555"

    monkeypatch.setattr(emulator, "_port_open", lambda port: False)
    assert emulator.cleanup_stale_emulators(FakeAdb()) == ["127.0.0.1:5555"]
    assert calls == [("disconnect", "127.0.0.1:5555")]


def test_probe_external_emulators_requires_online_state():
    calls = []

    class FakeAdb:
        def __init__(self):
            self.connected = False

        def devices(self):
            serials = ["127.0.0.1:7555"] if self.connected else []
            return [SimpleNamespace(serial=serial, online=True) for serial in serials]

        def run(self, *args, **kwargs):
            calls.append(args)
            assert args == ("connect", "127.0.0.1:7555")
            self.connected = True
            return "connected to 127.0.0.1:7555"

    results = emulator.probe_external_emulators(
        FakeAdb(), [{"name": "MuMu", "address": "127.0.0.1:7555", "kind": "tcp"}]
    )
    assert results == [
        {
            "name": "MuMu",
            "address": "127.0.0.1:7555",
            "ok": True,
            "message": "connected to 127.0.0.1:7555",
            "serial": "127.0.0.1:7555",
        }
    ]
    assert calls


def test_probe_external_emulators_reports_offline_after_connect():
    class FakeAdb:
        def devices(self):
            return []

        def run(self, *args, **kwargs):
            return "connected to 127.0.0.1:5555"

    results = emulator.probe_external_emulators(
        FakeAdb(), [{"name": "LDPlayer", "address": "127.0.0.1:5555", "kind": "tcp"}]
    )
    assert results[0]["ok"] is False
    assert results[0]["serial"] == ""
    assert "设备仍未在线" in results[0]["message"]


def test_probe_external_emulators_waits_for_device_registration():
    polls = []

    class FakeAdb:
        def devices(self):
            polls.append(None)
            serials = ["emulator-5554"] if len(polls) > 1 else []
            return [SimpleNamespace(serial=serial, online=True) for serial in serials]

        def run(self, *args, **kwargs):
            return "connected to 127.0.0.1:5555"

    results = emulator.probe_external_emulators(
        FakeAdb(),
        [{"name": "LDPlayer", "address": "127.0.0.1:5555", "kind": "tcp"}],
        wait=1,
    )
    assert results[0]["ok"] is True
    assert results[0]["serial"] == "emulator-5554"
    assert len(polls) >= 2
