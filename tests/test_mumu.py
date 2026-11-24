import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import mumu


def test_list_instances_uses_dynamic_adb_port(monkeypatch):
    payload = {
        "0": {
            "name": "MuMu安卓设备",
            "index": "0",
            "adb_host_ip": "127.0.0.1",
            "adb_port": 16384,
            "android_version": "15.0",
            "is_android_started": True,
            "is_process_started": True,
            "player_state": "start_finished",
        }
    }
    monkeypatch.setattr(mumu, "_run", lambda *a, **k: json.dumps(payload))
    instances = mumu.list_instances("mumu-cli")
    assert instances[0]["address"] == "127.0.0.1:16384"
    assert instances[0]["android_version"] == "15.0"


def test_mumu_cli_does_not_inherit_qt_platform(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    captured = {}

    class Result:
        returncode = 0
        stdout = b"{}"

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["env"] = kwargs["env"]
        return Result()

    monkeypatch.setattr(mumu.subprocess, "run", fake_run)
    mumu._run("mumu-cli", ["info", "--vmindex", "all"])
    assert "QT_QPA_PLATFORM" not in captured["env"]
    assert captured["command"][0] == "mumu-cli"
