"""Shared theme, widgets and small helpers for the Badger GUI."""
from __future__ import annotations

import html
import sys
import time

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QRect, Qt
from PySide6.QtGui import QColor, QFont, QPainter
from PySide6.QtWidgets import (
    QFrame,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QWidget,
)

DARK = dict(
    bg='#000000', card='#0a0a0a', input='#050505', sidebar='#000000',
    sb_hover='#101010', sb_active='#1a1a1a', border='#242424', border2='#333333',
    text1='#f5f5f5', text2='#a3a3a3', text3='#737373', text4='#3f3f3f',
    accent='#2563eb', accent2='#1d4ed8', accent_text='#60a5fa', accent_fg='#ffffff',
    success='#22c55e', error='#f87171',
    warning='#fbbf24', info='#38bdf8', sel='#0f2447',
)
LIGHT = dict(
    bg='#f2f2f6', card='#ffffff', input='#eeeef2', sidebar='#ffffff',
    sb_hover='#f2f2f6', sb_active='#e6e6ea', border='#d8d8dc', border2='#c8c8cc',
    text1='#1a1a22', text2='#6e6e78', text3='#9e9ea8', text4='#c0c0c8',
    accent='#2563eb', accent2='#1d4ed8', accent_text='#1d4ed8', accent_fg='#ffffff',
    success='#16a34a', error='#dc2626',
    warning='#ca8a04', info='#0284c7', sel='#dbeafe',
)
THEMES = {'dark': DARK, 'light': LIGHT}

_UI_FONT = 'Microsoft YaHei UI' if sys.platform != 'darwin' else 'PingFang SC'
_MONO_FONT = 'Consolas' if sys.platform != 'darwin' else 'Menlo'
_UI_SIZE = 9
_MONO_SIZE = 9


def configure_fonts(ui: str, mono: str, ui_size: int, mono_size: int) -> None:
    global _UI_FONT, _MONO_FONT, _UI_SIZE, _MONO_SIZE
    _UI_FONT = ui or _UI_FONT
    _MONO_FONT = mono or _MONO_FONT
    _UI_SIZE = int(ui_size or 9)
    _MONO_SIZE = int(mono_size or 9)


def ui_font(offset: int = 0, weight=None) -> QFont:
    font = QFont(_UI_FONT, max(6, _UI_SIZE + offset))
    if weight is not None:
        font.setWeight(weight)
    return font


def mono_font(offset: int = 0, weight=None) -> QFont:
    font = QFont(_MONO_FONT, max(6, _MONO_SIZE + offset))
    if weight is not None:
        font.setWeight(weight)
    return font


def build_qss(theme: str) -> str:
    c = THEMES.get(theme, DARK)
    small = max(7, _UI_SIZE - 1)
    return f'''
    QMainWindow, QWidget#central {{ background: {c['bg']}; }}
    QWidget {{ color: {c['text1']}; font-family: '{_UI_FONT}'; font-size: {_UI_SIZE}pt; }}

    QFrame#sidebar {{ background: {c['sidebar']}; border: none; }}
    QFrame#sidebar QLabel {{ background: transparent; }}
    QLabel#sb_logo {{ font-size: {_UI_SIZE + 4}pt; font-weight: 700; color: {c['text1']}; }}
    QLabel[class='sb_sub'] {{ color: {c['text3']}; font-size: {small}pt; }}
    QLabel[class='sb_foot'] {{ color: {c['text3']}; font-size: {small}pt; }}
    QFrame[class='sb_item'] {{ background: transparent; border-radius: 6px; }}
    QFrame[class='sb_item']:hover {{ background: {c['sb_hover']}; }}
    QFrame[class='sb_item'][active='true'] {{ background: {c['sb_active']}; }}
    QLabel[class='sb_icon'] {{ color: {c['text3']}; background: transparent; }}
    QLabel[class='sb_name'] {{ color: {c['text2']}; background: transparent; }}
    QFrame[class='sb_item'][active='true'] QLabel[class='sb_name'],
    QFrame[class='sb_item'][active='true'] QLabel[class='sb_icon'] {{ color: {c['accent_text']}; }}

    QWidget#header {{ background: {c['card']}; }}
    QLabel#page_title {{ font-size: {_UI_SIZE + 7}pt; font-weight: 600; color: {c['text1']}; }}
    QLabel#page_sub {{ color: {c['text3']}; font-size: {small}pt; }}
    QFrame#hline {{ background: {c['border']}; border: none; }}

    QFrame[class='card'] {{ background: {c['card']}; border: 1px solid {c['border']}; border-radius: 8px; }}
    QFrame[class='card'] QLabel {{ background: transparent; }}
    QLabel[class='bold'] {{ font-weight: 600; color: {c['text1']}; }}
    QLabel[class='muted'] {{ color: {c['text3']}; }}
    QLabel[class='accent'] {{ color: {c['accent_text']}; }}
    QLabel[class='warning'] {{ color: {c['warning']}; }}
    QLabel[class='error'] {{ color: {c['error']}; }}
    QPushButton {{
        background: {c['input']}; border: 1px solid {c['border2']}; border-radius: 5px;
        color: {c['text1']}; padding: 5px 12px; min-height: 18px;
    }}
    QPushButton:hover {{ border-color: {c['accent_text']}; color: {c['accent_text']}; }}
    QPushButton:pressed {{ background: {c['sb_active']}; }}
    QPushButton:disabled {{ color: {c['text4']}; border-color: {c['border']}; background: {c['input']}; }}
    QPushButton[class='primary'] {{
        background: {c['accent']}; border: 1px solid {c['accent']};
        color: {c['accent_fg']}; font-weight: 600;
    }}
    QPushButton[class='primary']:hover {{ background: {c['accent2']}; border-color: {c['accent2']}; color: {c['accent_fg']}; }}
    QPushButton[class='primary']:disabled {{ background: {c['border']}; border-color: {c['border']}; color: {c['text3']}; }}
    QPushButton[class='danger'] {{ color: {c['error']}; border-color: {c['error']}; background: transparent; }}
    QPushButton[class='danger']:hover {{ background: {c['error']}; color: #ffffff; }}
    QPushButton[class='flat'] {{ background: transparent; border: none; color: {c['text2']}; padding: 3px 6px; }}
    QPushButton[class='flat']:hover {{ color: {c['accent_text']}; }}

    QLineEdit, QComboBox {{
        background: {c['input']}; border: 1px solid {c['border2']}; border-radius: 5px;
        padding: 4px 8px; min-height: 18px; selection-background-color: {c['accent']};
        selection-color: {c['accent_fg']};
    }}
    QLineEdit:focus, QComboBox:focus {{ border-color: {c['accent_text']}; }}
    QComboBox::drop-down {{ border: none; width: 18px; }}
    QComboBox QAbstractItemView {{
        background: {c['input']}; border: 1px solid {c['border2']};
        selection-background-color: {c['sel']}; selection-color: {c['text1']}; outline: 0;
    }}

    QPlainTextEdit, QTextEdit {{
        background: {c['input']}; border: 1px solid {c['border']}; border-radius: 6px;
        color: {c['text1']}; selection-background-color: {c['accent']}; selection-color: {c['accent_fg']};
        padding: 4px;
    }}
    QPlainTextEdit:focus, QTextEdit:focus {{ border-color: {c['border2']}; }}

    QTableWidget, QTreeWidget {{
        background: {c['card']}; alternate-background-color: {c['input']};
        border: 1px solid {c['border']}; border-radius: 6px; gridline-color: {c['border']};
        selection-background-color: {c['sel']}; selection-color: {c['text1']}; outline: 0;
    }}
    QTableWidget::item, QTreeWidget::item {{ padding: 3px 4px; }}
    QHeaderView::section {{
        background: {c['input']}; color: {c['text2']}; border: none;
        border-bottom: 1px solid {c['border']}; border-right: 1px solid {c['border']};
        padding: 5px 6px; font-weight: 600;
    }}
    QTableCornerButton::section {{ background: {c['input']}; border: none; }}

    QTabWidget::pane {{
        background: {c['card']}; border: 1px solid {c['border']}; border-radius: 6px;
        top: -1px;
    }}
    QTabBar::tab {{
        background: {c['input']}; color: {c['text2']}; border: 1px solid {c['border']};
        border-bottom: none; border-top-left-radius: 6px; border-top-right-radius: 6px;
        padding: 6px 16px; margin-right: 2px;
    }}
    QTabBar::tab:hover {{ color: {c['text1']}; }}
    QTabBar::tab:selected {{
        background: {c['card']}; color: {c['text1']}; border-color: {c['border']};
        border-bottom: 1px solid {c['card']};
    }}

    QCheckBox {{ spacing: 6px; color: {c['text2']}; background: transparent; }}
    QCheckBox::indicator {{
        width: 14px; height: 14px; border: 1px solid {c['border2']};
        border-radius: 3px; background: {c['input']};
    }}
    QCheckBox::indicator:checked {{ background: {c['accent']}; border-color: {c['accent']}; }}

    QScrollArea {{ border: none; background: transparent; }}
    QScrollBar:vertical {{ background: transparent; width: 9px; margin: 0; }}
    QScrollBar::handle:vertical {{ background: {c['border2']}; border-radius: 4px; min-height: 28px; }}
    QScrollBar::handle:vertical:hover {{ background: {c['text3']}; }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
    QScrollBar:horizontal {{ background: transparent; height: 9px; margin: 0; }}
    QScrollBar::handle:horizontal {{ background: {c['border2']}; border-radius: 4px; min-width: 28px; }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}

    QSplitter::handle {{ background: {c['border']}; }}
    QToolTip {{ background: {c['card']}; color: {c['text1']}; border: 1px solid {c['border2']}; padding: 4px; }}
    '''


class StatusDot(QWidget):
    def __init__(self, theme: str = 'dark', parent=None):
        super().__init__(parent)
        self.setFixedSize(10, 10)
        self._color = QColor(THEMES[theme]['text4'])

    def set_color(self, color: str) -> None:
        self._color = QColor(color)
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self._color)
        painter.drawEllipse(1, 1, 8, 8)


class AnimatedStackedWidget(QStackedWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._anim = None

    def setCurrentIndexAnimated(self, index: int) -> None:
        if index == self.currentIndex():
            return
        old_index = self.currentIndex()
        widget = self.widget(index)
        if widget is None:
            self.setCurrentIndex(index)
            return
        height = self.height()
        offset = max(12, height // 8)
        delta = offset if index > old_index else -offset
        self.setCurrentIndex(index)
        final_rect = widget.geometry()
        start_rect = QRect(final_rect)
        start_rect.moveTop(final_rect.top() + delta)
        animation = QPropertyAnimation(widget, b'geometry')
        animation.setDuration(140)
        animation.setStartValue(start_rect)
        animation.setEndValue(final_rect)
        animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim = animation
        animation.start()


class LogView(QPlainTextEdit):
    def __init__(self, theme: str = 'dark', parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setFont(mono_font())
        self.setMaximumBlockCount(5000)
        self._records = []
        self._min_level = 0
        self._theme = theme

    def set_theme(self, theme: str) -> None:
        self._theme = theme
        self.render()

    @staticmethod
    def _level_rank(level: str) -> int:
        return {'debug': 0, 'info': 1, 'success': 1, 'warning': 2, 'error': 3}.get(level, 1)

    def _color(self, level: str) -> str:
        c = THEMES[self._theme]
        return {
            'debug': c['text3'], 'info': c['text1'], 'success': c['success'],
            'warning': c['warning'], 'error': c['error'],
        }.get(level, c['text1'])

    def add(self, level: str, message: str, tag: str = '') -> None:
        stamp = time.strftime('%H:%M:%S')
        self._records.append((stamp, level, tag, message))
        if len(self._records) > 5000:
            self._records = self._records[-5000:]
        if self._level_rank(level) >= self._min_level:
            self._append(stamp, level, tag, message)

    def _append(self, stamp: str, level: str, tag: str, message: str) -> None:
        accent = THEMES[self._theme]['accent_text']
        tag_html = f"<span style='color:{accent}'>{html.escape(tag)}</span> " if tag else ''
        body = html.escape(str(message)).replace('\n', '<br>')
        self.appendHtml(
            f"<span style='color:{THEMES[self._theme]['text3']}'>{stamp}</span> "
            f"{tag_html}<span style='color:{self._color(level)}'>{body}</span>"
        )
        bar = self.verticalScrollBar()
        bar.setValue(bar.maximum())

    def set_min_level(self, level: str) -> None:
        self._min_level = self._level_rank(level)
        self.render()

    def render(self) -> None:
        self.clear()
        for stamp, level, tag, message in self._records:
            if self._level_rank(level) >= self._min_level:
                self._append(stamp, level, tag, message)

    def records_text(self) -> str:
        lines = []
        for stamp, level, tag, message in self._records:
            prefix = f'[{stamp}][{level.upper()}]'
            if tag:
                prefix += f'[{tag}]'
            lines.append(f'{prefix} {message}')
        return '\n'.join(lines)

    def clear_all(self) -> None:
        self._records = []
        self.clear()


def make_card() -> QFrame:
    frame = QFrame()
    frame.setProperty('class', 'card')
    return frame


def make_label(text: str, cls: str = '', bold: bool = False, mono: bool = False) -> QLabel:
    label = QLabel()
    label.setText(text)
    if cls:
        label.setProperty('class', cls)
    if bold:
        label.setFont(ui_font(0, QFont.Weight.DemiBold))
    if mono:
        label.setFont(mono_font())
    return label


def make_button(text: str, callback=None, cls: str = '') -> QPushButton:
    button = QPushButton()
    button.setText(text)
    if cls:
        button.setProperty('class', cls)
    if callback is not None:
        button.clicked.connect(callback)
    return button


def make_entry(placeholder: str = '', width: int = 0) -> QLineEdit:
    entry = QLineEdit()
    entry.setPlaceholderText(placeholder)
    if width:
        entry.setFixedWidth(width)
    return entry
