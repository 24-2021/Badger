import json
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

pytest.importorskip("PySide6")

import gui


def test_save_config_stores_project_paths_relative(tmp_path, monkeypatch):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    config = dict(gui.DEFAULT_CONFIG)
    config["adb_path"] = os.path.join(gui.BASE_DIR, gui.BUNDLED_ADB)
    config["output_dir"] = os.path.join(gui.BASE_DIR, "analysis")
    config["jadx_path"] = os.path.join(tmp_path, "jadx", "jadx.bat")

    gui.save_config(config)

    stored = json.loads((tmp_path / "gui_config.json").read_text(encoding="utf-8"))
    assert stored["adb_path"] == gui.BUNDLED_ADB.replace(os.sep, "/")
    assert stored["output_dir"] == "analysis"
    assert stored["jadx_path"] == str(tmp_path / "jadx" / "jadx.bat").replace("\\", "/")
    assert os.path.isabs(config["adb_path"])


def test_load_config_resolves_relative_paths_and_rejects_apk_as_jadx(tmp_path, monkeypatch):
    config_file = tmp_path / "gui_config.json"
    config_file.write_text(
        json.dumps(
            {
                "adb_path": gui.BUNDLED_ADB.replace(os.sep, "/"),
                "output_dir": "analysis",
                "jadx_path": "应用宝.apk",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(gui, "CONFIG_FILE", str(config_file))

    config = gui.load_config()

    assert config["adb_path"] == os.path.join(gui.BASE_DIR, gui.BUNDLED_ADB)
    assert config["output_dir"] == os.path.join(gui.BASE_DIR, "analysis")
    assert config["jadx_path"] == ""
