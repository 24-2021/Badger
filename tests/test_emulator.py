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


def test_external_emulator_addresses_shape():
    values = emulator.external_emulator_addresses()
    assert values
    assert all(set(item) == {"name", "address", "kind"} for item in values)
    assert any(item["address"] == "127.0.0.1:7555" for item in values)
