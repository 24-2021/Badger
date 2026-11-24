import json
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

import gui  # noqa: E402


def test_main_window_builds_all_pages(monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "CONFIG_FILE", str(tmp_path / "gui_config.json"))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        assert window.windowTitle().startswith("app-kai")
        assert window._stack.count() == len(gui.MENU) == 9
        for key, _symbol, _label in gui.MENU:
            window._show(key)
            assert window._stack.currentWidget() is not None
            assert window._page_map[key] is not None
        assert window._avd_combo is not None
        assert "mcp_server.py" in window._mcp_cmd.text()
        assert "mcp_server.py" in window._mcp_command()
        config = json.loads(window._mcp_client_config())
        assert config["mcpServers"]["app-kai"]["args"][0].endswith("mcp_server.py")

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
