"""Runtime UI translation for the Badger desktop application.

The source language is Chinese. Every user-facing string is kept as Chinese in
the code base; :func:`tr` maps the exact string (or its dynamic fragments) to
the selected language. Widget setters are wrapped once so text assigned after
startup is translated as well, and :func:`retranslate_all` refreshes existing
widgets after a language switch.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable

from PySide6.QtCore import QEvent, QObject, Qt
from PySide6.QtWidgets import (
    QAbstractButton,
    QApplication,
    QComboBox,
    QFileDialog,
    QGroupBox,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QWidget,
)

from src.i18n_overrides import OVERRIDES

LANGUAGES = (("zh", "中文"), ("en", "English"), ("ru", "Русский"))
DEFAULT_LANGUAGE = "zh"
I18N_ROLE = int(Qt.ItemDataRole.UserRole) + 1000

_current = DEFAULT_LANGUAGE
_catalogs: dict[str, dict[str, str]] | None = None
_segment_patterns: dict[str, re.Pattern] = {}
_installed = False
_originals: dict[tuple[type, str], object] = {}


def _load_catalogs() -> dict[str, dict[str, str]]:
    global _catalogs
    if _catalogs is not None:
        return _catalogs
    catalogs: dict[str, dict[str, str]] = {}
    base = Path(__file__).resolve().parent
    for code, _name in LANGUAGES:
        if code == "zh":
            continue
        path = base / f"i18n_{code}.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        catalogs[code] = {
            str(key): str(value)
            for key, value in data.items()
            if isinstance(key, str) and isinstance(value, str)
        }
        catalogs[code].update(OVERRIDES.get(code, {}))
    _catalogs = catalogs
    return catalogs


def language() -> str:
    return _current


def set_language(code: str) -> str:
    global _current
    code = str(code or "").strip().lower()
    if code not in {item[0] for item in LANGUAGES}:
        code = DEFAULT_LANGUAGE
    _current = code
    return _current


def _is_dynamic_key(key: str) -> bool:
    return (
        key[:1].isspace()
        or key[-1:].isspace()
        or "\n" in key
        or "·" in key
        or key.endswith(("…", ": ", "："))
        or ": " in key
        or key.startswith(("）", "，", "；"))
    )


def _segment_pattern(code: str) -> re.Pattern | None:
    pattern = _segment_patterns.get(code)
    if pattern is not None:
        return pattern
    catalog = _load_catalogs().get(code, {})
    keys = [
        key
        for key in OVERRIDES.get(code, {})
        if len(key) >= 2
        and key.strip()
        and _is_dynamic_key(key)
        and any("\u4e00" <= ch <= "\u9fff" for ch in key)
    ]
    if not keys:
        return None
    keys.sort(key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(key) for key in keys))
    _segment_patterns[code] = pattern
    return pattern


def tr_exact(text: str) -> str:
    """Translate a known UI string without touching embedded user data."""
    if not isinstance(text, str) or not text or _current == "zh":
        return text
    return _load_catalogs().get(_current, {}).get(text, text)


def tr(text: str) -> str:
    """Translate a UI string, including dynamically composed status text."""
    if not isinstance(text, str) or not text or _current == "zh":
        return text
    translated = _load_catalogs().get(_current, {}).get(text)
    if translated is not None:
        return translated
    pattern = _segment_pattern(_current)
    if pattern is None:
        return text
    catalog = _load_catalogs()[_current]

    def replace(match: re.Match) -> str:
        return catalog.get(match.group(0), match.group(0))

    return pattern.sub(replace, text)


def _set_source(obj: object, text: str, key: str = "text") -> None:
    try:
        setattr(obj, f"_i18n_source_{key}", text)
    except (AttributeError, TypeError):
        pass


def _source(obj: object, key: str = "text") -> str | None:
    return getattr(obj, f"_i18n_source_{key}", None)


def source_text(obj: object, key: str = "text") -> str:
    """Return the untranslated source for a widget property.

    GUI logic that needs to branch on its own status labels uses this instead
    of comparing the displayed (possibly translated) text.
    """
    return _source(obj, key) or ""


def _patch(
    cls: type,
    name: str,
    index: int,
    translator=tr,
    source_key: str = "text",
) -> None:
    original = getattr(cls, name)
    _originals[(cls, name)] = original

    def wrapper(*args, **kwargs):
        if len(args) > index and isinstance(args[index], str):
            raw = args[index]
            _set_source(args[0], raw, source_key)
            args = list(args)
            args[index] = translator(raw)
            return original(*args, **kwargs)
        return original(*args, **kwargs)

    setattr(cls, name, wrapper)


def _patch_static(cls: type, name: str, positions: Iterable[int]) -> None:
    original = getattr(cls, name)
    _originals[(cls, name)] = original

    def wrapper(*args, **kwargs):
        args = list(args)
        for index in positions:
            if len(args) > index and isinstance(args[index], str):
                args[index] = tr(args[index])
        return original(*args, **kwargs)

    setattr(cls, name, wrapper)


def _patch_init(cls: type, text_position: int, translator=tr) -> None:
    original = cls.__init__
    _originals[(cls, "__init__")] = original

    def wrapper(self, *args, **kwargs):
        args = list(args)
        if len(args) > text_position and isinstance(args[text_position], str):
            raw = args[text_position]
            _set_source(self, raw, "text")
            args[text_position] = translator(raw)
        return original(self, *args, **kwargs)

    cls.__init__ = wrapper


def _translate_filter(value: str) -> str:
    parts = []
    for part in str(value).split(";;"):
        name, sep, patterns = part.partition(" (")
        if sep and patterns:
            parts.append(f"{tr(name.strip())} ({patterns}")
        else:
            parts.append(tr(part))
    return ";;".join(parts)


def _patch_dialogs() -> None:
    for name, positions in (
        ("information", (1, 2)),
        ("warning", (1, 2)),
        ("critical", (1, 2)),
        ("question", (1, 2)),
        ("about", (1, 2)),
    ):
        _patch_static(QMessageBox, name, positions)

    _patch_static(QInputDialog, "getText", (1, 2))
    _patch_static(QInputDialog, "getMultiLineText", (1, 2))
    _patch_static(QInputDialog, "getItem", (1, 2))
    _patch_static(QInputDialog, "getInt", (1, 2))

    for name in (
        "getOpenFileName",
        "getOpenFileNames",
        "getSaveFileName",
        "getExistingDirectory",
    ):
        original = getattr(QFileDialog, name)
        _originals[(QFileDialog, name)] = original

        def wrapper(*args, _original=original, **kwargs):
            args = list(args)
            if len(args) > 1 and isinstance(args[1], str):
                args[1] = tr(args[1])
            if len(args) > 3 and isinstance(args[3], str):
                args[3] = _translate_filter(args[3])
            return _original(*args, **kwargs)

        setattr(QFileDialog, name, wrapper)


def install() -> None:
    """Install setter wrappers once. Safe to call repeatedly."""
    global _installed
    if _installed:
        return
    _installed = True

    _patch(QLabel, "setText", 1)
    _patch(QAbstractButton, "setText", 1)
    _patch(QGroupBox, "setTitle", 1, source_key="title")
    _patch(QWidget, "setWindowTitle", 1, source_key="windowTitle")
    _patch(QWidget, "setToolTip", 1, source_key="tooltip")
    _patch(QLineEdit, "setPlaceholderText", 1, source_key="placeholder")
    _patch(QPlainTextEdit, "setPlaceholderText", 1, source_key="placeholder")
    _patch(QTextEdit, "setPlaceholderText", 1, source_key="placeholder")
    _patch(QTableWidgetItem, "setText", 1, tr_exact)
    _patch_init(QLabel, 0)
    _patch_init(QTableWidgetItem, 0, tr_exact)
    _patch_dialogs()
    _patch_combo()
    _patch_tabs()
    _patch_headers()
    install_event_filter()


def _patch_combo() -> None:
    originals = {
        "addItem": QComboBox.addItem,
        "addItems": QComboBox.addItems,
        "insertItem": QComboBox.insertItem,
        "setItemText": QComboBox.setItemText,
    }
    for name, original in originals.items():
        _originals[(QComboBox, name)] = original

    def add_item(self, text, *args):
        raw = text
        _originals[(QComboBox, "addItem")](self, tr_exact(raw), *args)
        self.setItemData(self.count() - 1, raw, I18N_ROLE)

    def add_items(self, texts):
        for text in list(texts):
            add_item(self, text)

    def insert_item(self, index, text, *args):
        raw = text
        _originals[(QComboBox, "insertItem")](self, index, tr_exact(raw), *args)
        self.setItemData(index, raw, I18N_ROLE)

    def set_item_text(self, index, text):
        raw = text
        _originals[(QComboBox, "setItemText")](self, index, tr_exact(raw))
        self.setItemData(index, raw, I18N_ROLE)

    QComboBox.addItem = add_item
    QComboBox.addItems = add_items
    QComboBox.insertItem = insert_item
    QComboBox.setItemText = set_item_text


def _patch_tabs() -> None:
    original_add = QTabWidget.addTab
    original_set = QTabWidget.setTabText
    _originals[(QTabWidget, "addTab")] = original_add
    _originals[(QTabWidget, "setTabText")] = original_set

    def add_tab(self, page, label):
        index = original_add(self, page, tr_exact(label))
        sources = getattr(self, "_i18n_tab_sources", {})
        sources[index] = label
        self._i18n_tab_sources = sources
        return index

    def set_tab_text(self, index, text):
        sources = getattr(self, "_i18n_tab_sources", {})
        sources[index] = text
        self._i18n_tab_sources = sources
        original_set(self, index, tr_exact(text))

    QTabWidget.addTab = add_tab
    QTabWidget.setTabText = set_tab_text


def _patch_headers() -> None:
    for name, orientation in (
        ("setHorizontalHeaderLabels", Qt.Orientation.Horizontal),
        ("setVerticalHeaderLabels", Qt.Orientation.Vertical),
    ):
        original = getattr(QTableWidget, name)
        _originals[(QTableWidget, name)] = original

        def wrapper(self, labels, _original=original, _orientation=orientation):
            labels = list(labels)
            sources = getattr(self, "_i18n_header_sources", {})
            for index, label in enumerate(labels):
                sources[(_orientation, index)] = label
            self._i18n_header_sources = sources
            _original(self, [tr_exact(label) for label in labels])

        setattr(QTableWidget, name, wrapper)


def _retranslate_text(obj: object, getter, setter, key: str = "text") -> None:
    try:
        current = getter()
    except RuntimeError:
        return
    source = _source(obj, key)
    if source is None:
        source = current
        _set_source(obj, source, key)
    translated = tr(source)
    if translated != current:
        setter(obj, translated)


def _retranslate_combo(combo: QComboBox) -> None:
    for index in range(combo.count()):
        raw = combo.itemData(index, I18N_ROLE)
        current = combo.itemText(index)
        if not isinstance(raw, str):
            raw = current
            combo.setItemData(index, raw, I18N_ROLE)
        translated = tr_exact(raw)
        if translated != current:
            _originals[(QComboBox, "setItemText")](combo, index, translated)


def _retranslate_tabs(tabs: QTabWidget) -> None:
    sources = getattr(tabs, "_i18n_tab_sources", {})
    for index in range(tabs.count()):
        current = tabs.tabText(index)
        raw = sources.get(index)
        if raw is None:
            raw = current
            sources[index] = raw
        translated = tr_exact(raw)
        if translated != current:
            _originals[(QTabWidget, "setTabText")](tabs, index, translated)
    tabs._i18n_tab_sources = sources


def _retranslate_headers(table: QTableWidget) -> None:
    sources = getattr(table, "_i18n_header_sources", {})
    for orientation, count, getter in (
        (
            Qt.Orientation.Horizontal,
            table.columnCount(),
            table.horizontalHeaderItem,
        ),
        (
            Qt.Orientation.Vertical,
            table.rowCount(),
            table.verticalHeaderItem,
        ),
    ):
        for index in range(count):
            item = getter(index)
            if item is None:
                continue
            current = item.text()
            key = (orientation, index)
            raw = sources.get(key)
            if raw is None:
                raw = current
                sources[key] = raw
            translated = tr_exact(raw)
            if translated != current:
                _originals[(QTableWidgetItem, "setText")](item, translated)
    table._i18n_header_sources = sources


def _retranslate_table_items(table: QTableWidget) -> None:
    for row in range(table.rowCount()):
        for column in range(table.columnCount()):
            item = table.item(row, column)
            if item is None:
                continue
            current = item.text()
            raw = _source(item)
            if raw is None:
                raw = current
                _set_source(item, raw)
            translated = tr_exact(raw)
            if translated != current:
                _originals[(QTableWidgetItem, "setText")](item, translated)


def _retranslate_tree_item(item: QTreeWidgetItem) -> None:
    sources = getattr(item, "_i18n_sources", None)
    if sources is None:
        sources = {}
    for column in range(item.columnCount()):
        current = item.text(column)
        raw = sources.get(column)
        if raw is None:
            raw = current
            sources[column] = raw
        translated = tr_exact(raw)
        if translated != current:
            item.setText(column, translated)
    item._i18n_sources = sources
    for index in range(item.childCount()):
        _retranslate_tree_item(item.child(index))


def _retranslate_widget(widget: QWidget) -> None:
    _retranslate_text(
        widget,
        widget.toolTip,
        lambda obj, value: _originals[(QWidget, "setToolTip")](obj, value),
        "tooltip",
    )
    if isinstance(widget, QLabel):
        _retranslate_text(
            widget,
            widget.text,
            lambda obj, value: _originals[(QLabel, "setText")](obj, value),
        )
    elif isinstance(widget, QAbstractButton):
        _retranslate_text(
            widget,
            widget.text,
            lambda obj, value: _originals[(QAbstractButton, "setText")](obj, value),
        )
    elif isinstance(widget, QGroupBox):
        _retranslate_text(
            widget,
            widget.title,
            lambda obj, value: _originals[(QGroupBox, "setTitle")](obj, value),
            "title",
        )
    else:
        _retranslate_text(
            widget,
            widget.windowTitle,
            lambda obj, value: _originals[(QWidget, "setWindowTitle")](obj, value),
            "windowTitle",
        )
    if isinstance(widget, QLineEdit):
        _retranslate_text(
            widget,
            widget.placeholderText,
            lambda obj, value: _originals[(QLineEdit, "setPlaceholderText")](obj, value),
            "placeholder",
        )
    elif isinstance(widget, (QPlainTextEdit, QTextEdit)):
        _retranslate_text(
            widget,
            widget.placeholderText,
            lambda obj, value: _originals[(QPlainTextEdit, "setPlaceholderText")](
                obj, value
            ),
            "placeholder",
        )
    if isinstance(widget, QComboBox):
        _retranslate_combo(widget)
    elif isinstance(widget, QTabWidget):
        _retranslate_tabs(widget)
    elif isinstance(widget, QTableWidget):
        _retranslate_headers(widget)
        _retranslate_table_items(widget)
    elif isinstance(widget, QTreeWidget):
        for index in range(widget.topLevelItemCount()):
            _retranslate_tree_item(widget.topLevelItem(index))


def retranslate_tree(root: QWidget) -> None:
    if root is None:
        return
    _retranslate_widget(root)
    for widget in root.findChildren(QWidget):
        _retranslate_widget(widget)


def retranslate_all() -> None:
    app = QApplication.instance()
    if app is None:
        return
    for widget in app.allWidgets():
        _retranslate_widget(widget)


class _TranslationFilter(QObject):
    def eventFilter(self, obj, event) -> bool:
        if event.type() == QEvent.Type.Show:
            if isinstance(obj, QWidget):
                retranslate_tree(obj)
        return False


_filter: _TranslationFilter | None = None


def install_event_filter() -> None:
    global _filter
    app = QApplication.instance()
    if app is None or _filter is not None:
        return
    _filter = _TranslationFilter(app)
    app.installEventFilter(_filter)
