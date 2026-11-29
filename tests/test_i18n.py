import json
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import (  # noqa: E402
    QApplication,
    QComboBox,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
)

import gui  # noqa: E402
import src.i18n as i18n  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_language():
    i18n.set_language("zh")
    yield
    i18n.set_language("zh")
    app = QApplication.instance()
    if app is not None:
        i18n.retranslate_all()


def test_exact_and_dynamic_translation():
    assert i18n.tr("控制台") == "控制台"
    i18n.set_language("en")
    assert i18n.tr_exact("控制台") == "Console"
    assert i18n.tr("已加载 3 个应用") == "Loaded 3 apps"
    i18n.set_language("ru")
    assert i18n.tr_exact("控制台") == "Консоль"
    assert i18n.tr("已加载 3 个应用") == "Загружено 3 приложений"
    assert i18n.tr("不存在的字符串") == "不存在的字符串"


def test_default_language_is_chinese():
    assert gui.DEFAULT_CONFIG["language"] == "zh"
    i18n.set_language("xx")
    assert i18n.language() == "zh"


def test_language_switch_updates_widgets_and_config(monkeypatch, tmp_path):
    config = tmp_path / "gui_config.json"
    monkeypatch.setattr(gui, "CONFIG_FILE", str(config))
    monkeypatch.setattr(gui.App, "_refresh_devices", lambda self, persist=True: None)
    app = QApplication.instance() or QApplication([])
    window = gui.App()
    try:
        assert window._language_combo.currentData() == "zh"
        assert window._page_title.text() == "控制台"
        index = window._language_combo.findData("en")
        window._language_combo.setCurrentIndex(index)
        app.processEvents()
        assert i18n.language() == "en"
        assert window._page_title.text() == "Console"
        nav = window._nav_rows["control"].findChildren(QLabel)
        assert nav[1].text() == "Console"
        assert window._log_level_combo.currentData() == "debug"
        window._show("logs")
        assert window._page_title.text() == "Runtime logs"
        assert json.loads(config.read_text(encoding="utf-8"))["language"] == "en"

        index = window._language_combo.findData("ru")
        window._language_combo.setCurrentIndex(index)
        app.processEvents()
        assert window._page_title.text() == "Журнал работы"
        assert i18n.tr("控制台") == "Консоль"

        index = window._language_combo.findData("zh")
        window._language_combo.setCurrentIndex(index)
        app.processEvents()
        assert window._page_title.text() == "运行日志"
        assert json.loads(config.read_text(encoding="utf-8"))["language"] == "zh"
    finally:
        window.close()
        app.processEvents()


def test_language_round_trip_restores_sources():
    label = QLabel("• 代理运行中安装的证书会与 Badger 代理 CA 合并，停止代理不会删除手动安装的证书。")
    table = QTableWidget(1, 2)
    table.setHorizontalHeaderLabels(["响应体", "完成"])
    table.setItem(0, 0, QTableWidgetItem("完成"))
    i18n.set_language("en")
    i18n.retranslate_all()
    assert label.text().startswith("• Certificates installed while the proxy")
    assert table.horizontalHeaderItem(0).text() == "Response body"
    assert table.item(0, 0).text() == "Done"
    i18n.set_language("zh")
    i18n.retranslate_all()
    assert label.text().startswith("• 代理运行中安装的证书")
    assert table.horizontalHeaderItem(0).text() == "响应体"
    assert table.item(0, 0).text() == "完成"


def test_dynamic_translation_does_not_replace_words_in_sentences():
    i18n.set_language("en")
    assert i18n.tr("这是未翻译的操作说明") == "这是未翻译的操作说明"
    assert i18n.tr("3 个应用") == "3 apps"


def test_combo_items_keep_user_data_verbatim():
    combo = QComboBox()
    combo.addItem("com.example.控制台")
    i18n.set_language("en")
    i18n.retranslate_all()
    assert combo.itemText(0) == "com.example.控制台"


def test_tooltip_does_not_overwrite_label_text():
    label = QLabel()
    label.setText("控制台")
    label.setToolTip("界面语言")
    combo = QComboBox()
    combo.setToolTip("界面语言")
    i18n.set_language("en")
    i18n.retranslate_all()
    assert label.text() == "Console"
    assert label.toolTip() == "UI language"
    assert combo.toolTip() == "UI language"
    assert i18n.source_text(label) == "控制台"
    i18n.set_language("ru")
    i18n.retranslate_all()
    assert label.text() == "Консоль"
    assert label.toolTip() == "Язык интерфейса"
    assert combo.toolTip() == "Язык интерфейса"
    i18n.set_language("zh")
    i18n.retranslate_all()
    assert combo.toolTip() == "界面语言"
