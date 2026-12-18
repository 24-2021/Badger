"""Embedded ANSI terminal for the native ADBSpy console.

The widget is intentionally small and dependency-free: it keeps a VT100-style
cell buffer, forwards raw key events to the connected process and renders the
visible screen plus scrollback.  It focuses on the sequences interactive
Android shells and terminal programs actually emit (cursor movement, erase,
SGR colours, alternate screen, scroll regions) rather than implementing every
historical terminal extension.
"""
from __future__ import annotations

import codecs
import unicodedata
from collections import deque
from dataclasses import dataclass, replace
from typing import Deque, List, Optional, Sequence, Tuple

from PySide6.QtCore import QPoint, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QKeyEvent, QPainter, QPen
from PySide6.QtWidgets import QApplication, QWidget

from src.ui_theme import THEMES, mono_font

_DEFAULT_FG = None
_DEFAULT_BG = None

_ANSI_NAMES = (
    "black",
    "red",
    "green",
    "brown",
    "blue",
    "magenta",
    "cyan",
    "white",
)
_BRIGHT_NAMES = tuple("bright" + name for name in _ANSI_NAMES)

_DARK_ANSI = {
    "black": "#3f3f46",
    "red": "#f87171",
    "green": "#4ade80",
    "brown": "#fbbf24",
    "yellow": "#fbbf24",
    "blue": "#60a5fa",
    "magenta": "#c084fc",
    "cyan": "#22d3ee",
    "white": "#e4e4e7",
    "brightblack": "#71717a",
    "brightred": "#fca5a5",
    "brightgreen": "#86efac",
    "brightbrown": "#fde68a",
    "brightyellow": "#fde68a",
    "brightblue": "#93c5fd",
    "brightmagenta": "#d8b4fe",
    "brightcyan": "#67e8f9",
    "brightwhite": "#fafafa",
}
_LIGHT_ANSI = {
    "black": "#3f3f46",
    "red": "#b91c1c",
    "green": "#15803d",
    "brown": "#a16207",
    "yellow": "#a16207",
    "blue": "#1d4ed8",
    "magenta": "#7e22ce",
    "cyan": "#0e7490",
    "white": "#52525b",
    "brightblack": "#71717a",
    "brightred": "#dc2626",
    "brightgreen": "#16a34a",
    "brightbrown": "#ca8a04",
    "brightyellow": "#ca8a04",
    "brightblue": "#2563eb",
    "brightmagenta": "#9333ea",
    "brightcyan": "#0891b2",
    "brightwhite": "#18181b",
}


def _char_width(char: str) -> int:
    """Return the display width of one code point (0, 1 or 2 cells)."""
    if not char:
        return 0
    code = ord(char)
    if code == 0x200D or 0xFE00 <= code <= 0xFE0F:
        return 0
    if unicodedata.combining(char):
        return 0
    if unicodedata.east_asian_width(char) in ("W", "F"):
        return 2
    if 0x1F300 <= code <= 0x1FAFF:
        return 2
    return 1


@dataclass(frozen=True)
class Cell:
    """One terminal cell.  Frozen so scrollback rows can share cells safely."""

    ch: str = " "
    fg: object = _DEFAULT_FG
    bg: object = _DEFAULT_BG
    bold: bool = False
    underline: bool = False
    reverse: bool = False


BLANK = Cell()


@dataclass(frozen=True)
class Attributes:
    fg: object = _DEFAULT_FG
    bg: object = _DEFAULT_BG
    bold: bool = False
    underline: bool = False
    reverse: bool = False


def _blank_row(columns: int) -> List[Cell]:
    return [BLANK] * columns


def _clamp(value: int, low: int, high: int) -> int:
    return low if value < low else high if value > high else value


class TerminalScreen:
    """Small VT100 screen buffer used by :class:`TerminalView`."""

    MAX_HISTORY = 5000

    def __init__(self, columns: int = 80, lines: int = 24) -> None:
        self.columns = max(20, int(columns))
        self.lines = max(4, int(lines))
        self.history: Deque[Tuple[Cell, ...]] = deque(maxlen=self.MAX_HISTORY)
        self._alt_buffer: Optional[List[List[Cell]]] = None
        self._saved_alt: Optional[Tuple] = None
        self._saved_cursor: Optional[Tuple] = None
        self.title = ""
        self.response: Optional[object] = None
        self.reset()

    # -- buffers ---------------------------------------------------------

    @property
    def alt_screen(self) -> bool:
        return self._alt_buffer is not None

    @property
    def buffer(self) -> List[List[Cell]]:
        return self._buffer

    def _new_buffer(self) -> List[List[Cell]]:
        return [_blank_row(self.columns) for _ in range(self.lines)]

    def reset(self) -> None:
        self._main_buffer = self._new_buffer()
        self._buffer = self._main_buffer
        self._alt_buffer = None
        self._saved_alt = None
        self._saved_cursor = None
        self.history.clear()
        self.cursor_x = 0
        self.cursor_y = 0
        self.attrs = Attributes()
        self.cursor_visible = True
        self.autowrap = True
        self.origin_mode = False
        self.insert_mode = False
        self.newline_mode = False
        self.scroll_top = 0
        self.scroll_bottom = self.lines - 1
        self._wrap_pending = False
        self._last_char = ""
        self._tabs = set(range(8, self.columns, 8))
        self._state = "normal"
        self._csi_buf = ""
        self._osc = ""
        self._string_escape = False
        self.title = ""

    def resize(self, lines: int, columns: int) -> None:
        lines = max(4, int(lines))
        columns = max(20, int(columns))
        if lines == self.lines and columns == self.columns:
            return
        old_lines = self.lines
        removed = max(0, old_lines - lines)
        self.columns = columns
        self.lines = lines
        self.scroll_top = 0
        self.scroll_bottom = self.lines - 1
        self._tabs = set(range(8, self.columns, 8))

        def adjust(buf: List[List[Cell]], keep_bottom: bool) -> None:
            if keep_bottom and len(buf) > lines:
                for _ in range(len(buf) - lines):
                    self.history.append(tuple(buf.pop(0)))
            elif len(buf) > lines:
                del buf[: len(buf) - lines]
            while len(buf) < lines:
                buf.append(_blank_row(columns))
            for row in buf:
                if len(row) > columns:
                    del row[columns:]
                elif len(row) < columns:
                    row.extend([BLANK] * (columns - len(row)))

        # While the alternate screen is active the main buffer is hidden; do not
        # push its lines into scrollback just because the window shrank.
        adjust(self._main_buffer, self._alt_buffer is None)
        if self._alt_buffer is not None:
            adjust(self._alt_buffer, False)
        if removed:
            if self.cursor_y >= lines:
                self.cursor_y = lines - 1
            else:
                self.cursor_y = max(0, self.cursor_y - removed)
            if self._saved_alt is not None:
                x, y, attrs, top, bottom = self._saved_alt
                self._saved_alt = (
                    x,
                    max(0, y - removed),
                    attrs,
                    0,
                    self.lines - 1,
                )
        self.cursor_x = _clamp(self.cursor_x, 0, self.columns)
        self.cursor_y = _clamp(self.cursor_y, 0, self.lines - 1)
        self._wrap_pending = False

    # -- cursor / movement ----------------------------------------------

    def _advance_line(self) -> None:
        if self.cursor_y == self.scroll_bottom:
            self._scroll_up(1)
        else:
            self.cursor_y = min(self.lines - 1, self.cursor_y + 1)

    def _reverse_line(self) -> None:
        if self.cursor_y == self.scroll_top:
            self._scroll_down(1)
        else:
            self.cursor_y = max(0, self.cursor_y - 1)

    def _scroll_up(self, count: int = 1) -> None:
        count = max(1, min(count, self.scroll_bottom - self.scroll_top + 1))
        top, bottom = self.scroll_top, self.scroll_bottom
        if top == 0 and not self.alt_screen:
            for _ in range(count):
                self.history.append(tuple(self._buffer[top]))
        for _ in range(count):
            del self._buffer[top]
            self._buffer.insert(bottom, _blank_row(self.columns))

    def _scroll_down(self, count: int = 1) -> None:
        count = max(1, min(count, self.scroll_bottom - self.scroll_top + 1))
        top, bottom = self.scroll_top, self.scroll_bottom
        for _ in range(count):
            del self._buffer[bottom]
            self._buffer.insert(top, _blank_row(self.columns))

    def _carriage_return(self) -> None:
        self.cursor_x = 0
        self._wrap_pending = False

    def _backspace(self) -> None:
        self.cursor_x = max(0, self.cursor_x - 1)
        self._wrap_pending = False

    def _tab(self, count: int = 1) -> None:
        for _ in range(count):
            nxt = self.columns - 1
            for stop in sorted(self._tabs):
                if stop > self.cursor_x:
                    nxt = min(stop, self.columns - 1)
                    break
            self.cursor_x = nxt
        self._wrap_pending = False

    def _back_tab(self, count: int = 1) -> None:
        for _ in range(count):
            prev = 0
            for stop in sorted(self._tabs, reverse=True):
                if stop < self.cursor_x:
                    prev = stop
                    break
            self.cursor_x = prev
        self._wrap_pending = False

    # -- writing ---------------------------------------------------------

    def _ensure_width(self, width: int) -> None:
        if self._wrap_pending:
            self.cursor_x = 0
            self._advance_line()
            self._wrap_pending = False
        if self.cursor_x + width > self.columns:
            if self.autowrap:
                self.cursor_x = 0
                self._advance_line()
            else:
                self.cursor_x = max(0, self.columns - width)

    def _write_char(self, char: str) -> None:
        width = _char_width(char)
        if width == 0:
            # Combining marks attach to the previous printable cell.
            y = self.cursor_y
            for x in range(min(self.cursor_x, self.columns) - 1, -1, -1):
                if self._buffer[y][x].ch:
                    self._buffer[y][x] = replace(
                        self._buffer[y][x], ch=self._buffer[y][x].ch + char
                    )
                    break
            return
        self._ensure_width(width)
        y = self.cursor_y
        x = self.cursor_x
        if self.insert_mode:
            row = self._buffer[y]
            row[x:x] = [BLANK] * width
            del row[self.columns:]
        cell = Cell(
            ch=char,
            fg=self.attrs.fg,
            bg=self.attrs.bg,
            bold=self.attrs.bold,
            underline=self.attrs.underline,
            reverse=self.attrs.reverse,
        )
        self._buffer[y][x] = cell
        if width == 2 and x + 1 < self.columns:
            self._buffer[y][x + 1] = replace(cell, ch="")
        self._last_char = char
        self.cursor_x += width
        if self.cursor_x >= self.columns:
            if self.autowrap:
                self.cursor_x = self.columns
                self._wrap_pending = True
            else:
                self.cursor_x = self.columns - 1

    # -- erase -----------------------------------------------------------

    def _erase_line(self, mode: int) -> None:
        row = self._buffer[self.cursor_y]
        x = min(self.cursor_x, self.columns - 1)
        if mode == 0:
            start, end = x, self.columns
        elif mode == 1:
            start, end = 0, x + 1
        else:
            start, end = 0, self.columns
        for i in range(start, end):
            row[i] = BLANK

    def _erase_display(self, mode: int) -> None:
        if mode == 0:
            self._erase_line(0)
            for y in range(self.cursor_y + 1, self.lines):
                self._buffer[y] = _blank_row(self.columns)
        elif mode == 1:
            self._erase_line(1)
            for y in range(0, self.cursor_y):
                self._buffer[y] = _blank_row(self.columns)
        else:
            for y in range(self.lines):
                self._buffer[y] = _blank_row(self.columns)
            if mode == 3:
                self.history.clear()

    def _erase_chars(self, count: int) -> None:
        row = self._buffer[self.cursor_y]
        for x in range(self.cursor_x, min(self.columns, self.cursor_x + count)):
            row[x] = BLANK
        self._wrap_pending = False

    def _insert_chars(self, count: int) -> None:
        row = self._buffer[self.cursor_y]
        x = min(self.cursor_x, self.columns)
        count = max(0, min(count, self.columns - x))
        row[x:x] = [BLANK] * count
        del row[self.columns:]
        self._wrap_pending = False

    def _delete_chars(self, count: int) -> None:
        row = self._buffer[self.cursor_y]
        x = min(self.cursor_x, self.columns)
        del row[x : x + count]
        row.extend([BLANK] * (self.columns - len(row)))
        self._wrap_pending = False

    def _insert_lines(self, count: int) -> None:
        top, bottom = self.scroll_top, self.scroll_bottom
        if not top <= self.cursor_y <= bottom:
            return
        for _ in range(min(count, bottom - self.cursor_y + 1)):
            del self._buffer[bottom]
            self._buffer.insert(self.cursor_y, _blank_row(self.columns))
        self.cursor_x = 0
        self._wrap_pending = False

    def _delete_lines(self, count: int) -> None:
        top, bottom = self.scroll_top, self.scroll_bottom
        if not top <= self.cursor_y <= bottom:
            return
        for _ in range(min(count, bottom - self.cursor_y + 1)):
            del self._buffer[self.cursor_y]
            self._buffer.insert(bottom, _blank_row(self.columns))
        self.cursor_x = 0
        self._wrap_pending = False

    # -- modes / state ---------------------------------------------------

    def _set_alt_screen(self, enabled: bool) -> None:
        if enabled:
            if self._alt_buffer is not None:
                return
            self._saved_alt = (
                self.cursor_x,
                self.cursor_y,
                self.attrs,
                self.scroll_top,
                self.scroll_bottom,
            )
            self._alt_buffer = self._new_buffer()
            self._buffer = self._alt_buffer
            self.cursor_x = 0
            self.cursor_y = 0
            self.attrs = Attributes()
            self.scroll_top = 0
            self.scroll_bottom = self.lines - 1
        else:
            if self._alt_buffer is None:
                return
            self._buffer = self._main_buffer
            self._alt_buffer = None
            if self._saved_alt is not None:
                x, y, attrs, top, bottom = self._saved_alt
                self.cursor_x = _clamp(x, 0, self.columns)
                self.cursor_y = _clamp(y, 0, self.lines - 1)
                self.attrs = attrs
                self.scroll_top = _clamp(top, 0, self.lines - 1)
                self.scroll_bottom = _clamp(bottom, self.scroll_top, self.lines - 1)
                self._saved_alt = None
        self._wrap_pending = False

    # -- CSI -------------------------------------------------------------

    def _respond(self, text: str) -> None:
        if callable(self.response):
            self.response(text)

    def _sgr(self, raw: str) -> None:
        params: List[int] = []
        for part in raw.replace(":", ";").split(";"):
            try:
                params.append(int(part) if part else 0)
            except ValueError:
                params.append(0)
        if not params:
            params = [0]
        i = 0
        attrs = self.attrs
        while i < len(params):
            code = params[i]
            if code == 0:
                attrs = Attributes()
            elif code == 1:
                attrs = replace(attrs, bold=True)
            elif code == 4:
                attrs = replace(attrs, underline=True)
            elif code == 7:
                attrs = replace(attrs, reverse=True)
            elif code == 22:
                attrs = replace(attrs, bold=False)
            elif code == 24:
                attrs = replace(attrs, underline=False)
            elif code == 27:
                attrs = replace(attrs, reverse=False)
            elif 30 <= code <= 37:
                attrs = replace(attrs, fg=_ANSI_NAMES[code - 30])
            elif code == 39:
                attrs = replace(attrs, fg=_DEFAULT_FG)
            elif 40 <= code <= 47:
                attrs = replace(attrs, bg=_ANSI_NAMES[code - 40])
            elif code == 49:
                attrs = replace(attrs, bg=_DEFAULT_BG)
            elif 90 <= code <= 97:
                attrs = replace(attrs, fg=_BRIGHT_NAMES[code - 90])
            elif 100 <= code <= 107:
                attrs = replace(attrs, bg=_BRIGHT_NAMES[code - 100])
            elif code in (38, 48):
                target = "fg" if code == 38 else "bg"
                if i + 2 < len(params) and params[i + 1] == 5:
                    attrs = replace(attrs, **{target: _clamp(params[i + 2], 0, 255)})
                    i += 2
                elif i + 4 < len(params) and params[i + 1] == 2:
                    attrs = replace(
                        attrs,
                        **{
                            target: (
                                _clamp(params[i + 2], 0, 255),
                                _clamp(params[i + 3], 0, 255),
                                _clamp(params[i + 4], 0, 255),
                            )
                        },
                    )
                    i += 4
            i += 1
        self.attrs = attrs

    def _set_margins(self, top: int, bottom: int) -> None:
        top = _clamp(top, 0, self.lines - 2)
        bottom = _clamp(bottom, top + 1, self.lines - 1)
        self.scroll_top = top
        self.scroll_bottom = bottom
        self.cursor_x = 0
        self.cursor_y = top if self.origin_mode else 0
        self._wrap_pending = False

    def _handle_csi(self, raw: str, final: str) -> None:
        private = ""
        body = raw
        while body[:1] in ("?", ">", "!", "<", "="):
            private += body[0]
            body = body[1:]
        numbers: List[int] = []
        for part in body.replace(":", ";").split(";"):
            if part == "":
                numbers.append(0)
                continue
            try:
                numbers.append(int(part))
            except ValueError:
                numbers.append(0)
        if not numbers:
            numbers = [0]
        first = numbers[0] or 0
        second = numbers[1] if len(numbers) > 1 else 0
        count = max(1, first)

        if final == "A":
            self.cursor_y = max(self.scroll_top, self.cursor_y - count)
            self._wrap_pending = False
        elif final == "B":
            self.cursor_y = min(self.scroll_bottom, self.cursor_y + count)
            self._wrap_pending = False
        elif final == "C":
            self.cursor_x = min(self.columns - 1, self.cursor_x + count)
            self._wrap_pending = False
        elif final == "D":
            self.cursor_x = max(0, self.cursor_x - count)
            self._wrap_pending = False
        elif final == "E":
            self.cursor_y = min(self.scroll_bottom, self.cursor_y + count)
            self.cursor_x = 0
            self._wrap_pending = False
        elif final == "F":
            self.cursor_y = max(self.scroll_top, self.cursor_y - count)
            self.cursor_x = 0
            self._wrap_pending = False
        elif final in ("G", "`"):
            self.cursor_x = _clamp((first or 1) - 1, 0, self.columns - 1)
            self._wrap_pending = False
        elif final in ("H", "f"):
            row = (first or 1) - 1
            col = (second or 1) - 1
            if self.origin_mode:
                row += self.scroll_top
            self.cursor_y = _clamp(row, 0, self.lines - 1)
            self.cursor_x = _clamp(col, 0, self.columns - 1)
            self._wrap_pending = False
        elif final == "d":
            self.cursor_y = _clamp((first or 1) - 1, 0, self.lines - 1)
            self._wrap_pending = False
        elif final == "J":
            self._erase_display(first)
        elif final == "K":
            self._erase_line(first)
        elif final == "X":
            self._erase_chars(count)
        elif final == "@":
            self._insert_chars(count)
        elif final == "P":
            self._delete_chars(count)
        elif final == "L":
            self._insert_lines(count)
        elif final == "M":
            self._delete_lines(count)
        elif final == "S":
            self._scroll_up(count)
        elif final == "T":
            self._scroll_down(count)
        elif final == "b":
            if self._last_char:
                for _ in range(min(count, self.columns * self.lines)):
                    self._write_char(self._last_char)
        elif final == "g":
            if first == 0:
                self._tabs.discard(self.cursor_x)
            elif first == 3:
                self._tabs.clear()
        elif final == "r":
            top = (first or 1) - 1
            bottom = (second or self.lines) - 1
            self._set_margins(top, bottom)
        elif final == "s":
            self._saved_cursor = (
                self.cursor_x,
                self.cursor_y,
                self.attrs,
                self.scroll_top,
                self.scroll_bottom,
            )
        elif final == "u":
            if self._saved_cursor:
                x, y, attrs, top, bottom = self._saved_cursor
                self.cursor_x = _clamp(x, 0, self.columns - 1)
                self.cursor_y = _clamp(y, 0, self.lines - 1)
                self.attrs = attrs
                self.scroll_top = _clamp(top, 0, self.lines - 1)
                self.scroll_bottom = _clamp(bottom, self.scroll_top, self.lines - 1)
            self._wrap_pending = False
        elif final == "m":
            self._sgr(body)
        elif final in ("h", "l"):
            enabled = final == "h"
            for value in numbers:
                if private == "?":
                    if value in (47, 1047, 1049):
                        self._set_alt_screen(enabled)
                    elif value == 25:
                        self.cursor_visible = enabled
                    elif value == 6:
                        self.origin_mode = enabled
                        self.cursor_x = 0
                        self.cursor_y = 0
                    elif value == 7:
                        self.autowrap = enabled
                    elif value == 1048:
                        if enabled:
                            self._saved_cursor = (
                                self.cursor_x,
                                self.cursor_y,
                                self.attrs,
                                self.scroll_top,
                                self.scroll_bottom,
                            )
                        elif self._saved_cursor:
                            x, y, attrs, top, bottom = self._saved_cursor
                            self.cursor_x = _clamp(x, 0, self.columns - 1)
                            self.cursor_y = _clamp(y, 0, self.lines - 1)
                            self.attrs = attrs
                            self.scroll_top = _clamp(top, 0, self.lines - 1)
                            self.scroll_bottom = _clamp(bottom, self.scroll_top, self.lines - 1)
                            self._wrap_pending = False
                elif value == 4:
                    self.insert_mode = enabled
                elif value == 20:
                    self.newline_mode = enabled
        elif final == "n":
            if first == 5:
                self._respond("\x1b[0n")
            elif first == 6:
                self._respond(
                    f"\x1b[{self.cursor_y + 1};{self.cursor_x + 1}R"
                )
        elif final == "c":
            if private == ">":
                self._respond("\x1b[>0;1;0c")
            elif first == 0:
                self._respond("\x1b[?62;22c")
        elif final == "t":
            pass
        elif final == "q":
            pass

    # -- parsing ---------------------------------------------------------

    def _esc(self, char: str) -> None:
        if char == "[":
            self._state = "csi"
            self._csi_buf = ""
        elif char == "]":
            self._state = "osc"
            self._osc = ""
        elif char in ("P", "^", "_"):
            self._state = "string"
            self._osc = ""
        elif char == "7":
            self._saved_cursor = (
                self.cursor_x,
                self.cursor_y,
                self.attrs,
                self.scroll_top,
                self.scroll_bottom,
            )
        elif char == "8" and self._saved_cursor:
            x, y, attrs, top, bottom = self._saved_cursor
            self.cursor_x = _clamp(x, 0, self.columns - 1)
            self.cursor_y = _clamp(y, 0, self.lines - 1)
            self.attrs = attrs
            self.scroll_top = _clamp(top, 0, self.lines - 1)
            self.scroll_bottom = _clamp(bottom, self.scroll_top, self.lines - 1)
        elif char == "D":
            self._advance_line()
        elif char == "M":
            self._reverse_line()
        elif char == "E":
            self.cursor_x = 0
            self._advance_line()
        elif char == "c":
            self.reset()
        elif char == "H":
            self._tabs.add(self.cursor_x)
        elif char in ("(", ")", "*", "+"):
            self._state = "charset"
        elif char == "#":
            self._state = "hash"
        elif char == "\\":
            self._state = "normal"
        else:
            self._state = "normal"

    def feed(self, text: str) -> None:
        """Consume decoded terminal text, preserving split escape sequences."""
        i = 0
        while i < len(text):
            char = text[i]
            if self._state == "normal":
                if char == "\x1b":
                    self._state = "esc"
                elif char == "\x9b":
                    self._state = "csi"
                    self._csi_buf = ""
                elif char == "\r":
                    self._carriage_return()
                elif char in ("\n", "\x0b", "\x0c"):
                    if self.newline_mode:
                        self._carriage_return()
                    self._advance_line()
                    self._wrap_pending = False
                elif char == "\b":
                    self._backspace()
                elif char == "\t":
                    self._tab()
                elif char == "\x08":
                    self._backspace()
                elif char == "\x07":
                    pass
                elif char == "\x0e" or char == "\x0f":
                    pass
                elif char < " " or char == "\x7f":
                    pass
                else:
                    self._write_char(char)
                i += 1
            elif self._state == "esc":
                self._esc(char)
                i += 1
            elif self._state == "csi":
                if char == "\x1b":
                    self._state = "esc"
                elif 0x40 <= ord(char) <= 0x7E:
                    self._state = "normal"
                    self._handle_csi(self._csi_buf, char)
                    self._csi_buf = ""
                else:
                    self._csi_buf += char
                i += 1
            elif self._state == "osc":
                if char == "\x07":
                    self._state = "normal"
                    self.title = self._osc
                elif char == "\x1b":
                    self._state = "osc_esc"
                else:
                    self._osc += char
                i += 1
            elif self._state == "osc_esc":
                if char == "\\":
                    self._state = "normal"
                    self.title = self._osc
                else:
                    self._state = "osc"
                    self._osc += "\x1b" + char
                i += 1
            elif self._state == "string":
                if char == "\x1b":
                    self._state = "string_esc"
                elif char == "\x07":
                    self._state = "normal"
                i += 1
            elif self._state == "string_esc":
                self._state = "normal" if char == "\\" else "string"
                i += 1
            elif self._state == "charset":
                self._state = "normal"
                i += 1
            elif self._state == "hash":
                if char == "8":
                    for y in range(self.lines):
                        self._buffer[y] = [
                            Cell(
                                ch="E",
                                fg=self.attrs.fg,
                                bg=self.attrs.bg,
                                bold=self.attrs.bold,
                            )
                            for _ in range(self.columns)
                        ]
                self._state = "normal"
                i += 1
            else:
                self._state = "normal"
                i += 1

    # -- test / rendering helpers ---------------------------------------

    def display(self) -> List[str]:
        out = []
        for row in self._buffer:
            out.append("".join(cell.ch for cell in row))
        return out


def key_to_bytes(
    key: int,
    text: str,
    modifiers: int = 0,
    application_cursor: bool = False,
) -> Optional[bytes]:
    """Map a Qt key event to the bytes a VT100 terminal would send."""
    ctrl = bool(modifiers & Qt.KeyboardModifier.ControlModifier.value)
    alt = bool(modifiers & Qt.KeyboardModifier.AltModifier.value)
    shift = bool(modifiers & Qt.KeyboardModifier.ShiftModifier.value)
    key = int(key)

    # Navigation keys first: Ctrl/Alt variants are CSI modifier sequences.
    arrows = {
        int(Qt.Key.Key_Up): "A",
        int(Qt.Key.Key_Down): "B",
        int(Qt.Key.Key_Right): "C",
        int(Qt.Key.Key_Left): "D",
    }
    if key in arrows:
        final = arrows[key]
        mod = 1 + (1 if shift else 0) + (2 if alt else 0) + (4 if ctrl else 0)
        if mod == 1:
            return (b"\x1bO" if application_cursor else b"\x1b[") + final.encode()
        return f"\x1b[1;{mod}{final}".encode()

    homes = {
        int(Qt.Key.Key_Home): "H",
        int(Qt.Key.Key_End): "F",
    }
    if key in homes:
        final = homes[key]
        mod = 1 + (1 if shift else 0) + (2 if alt else 0) + (4 if ctrl else 0)
        if mod == 1:
            return (b"\x1bO" if application_cursor else b"\x1b[") + final.encode()
        return f"\x1b[1;{mod}{final}".encode()

    function_keys = {
        int(Qt.Key.Key_F1): b"\x1bOP",
        int(Qt.Key.Key_F2): b"\x1bOQ",
        int(Qt.Key.Key_F3): b"\x1bOR",
        int(Qt.Key.Key_F4): b"\x1bOS",
        int(Qt.Key.Key_F5): b"\x1b[15~",
        int(Qt.Key.Key_F6): b"\x1b[17~",
        int(Qt.Key.Key_F7): b"\x1b[18~",
        int(Qt.Key.Key_F8): b"\x1b[19~",
        int(Qt.Key.Key_F9): b"\x1b[20~",
        int(Qt.Key.Key_F10): b"\x1b[21~",
        int(Qt.Key.Key_F11): b"\x1b[23~",
        int(Qt.Key.Key_F12): b"\x1b[24~",
    }
    if key in function_keys:
        return function_keys[key]

    special = {
        int(Qt.Key.Key_Insert): b"\x1b[2~",
        int(Qt.Key.Key_Delete): b"\x1b[3~",
        int(Qt.Key.Key_PageUp): b"\x1b[5~",
        int(Qt.Key.Key_PageDown): b"\x1b[6~",
    }
    if key in special:
        return special[key]

    if key in (int(Qt.Key.Key_Return), int(Qt.Key.Key_Enter)):
        return b"\r"
    if key == int(Qt.Key.Key_Backspace):
        return b"\x08" if ctrl else b"\x7f"
    if key == int(Qt.Key.Key_Tab):
        return b"\x1b[Z" if shift else b"\t"
    if key == int(Qt.Key.Key_Escape):
        return b"\x1b"
    if key == int(Qt.Key.Key_Space) and ctrl:
        return b"\x00"

    if ctrl and not alt:
        letters = (
            int(Qt.Key.Key_A),
            int(Qt.Key.Key_Z),
        )
        if letters[0] <= key <= letters[1]:
            return bytes([key - letters[0] + 1])
        ctrl_codes = {
            int(Qt.Key.Key_Space): 0,
            int(Qt.Key.Key_BracketLeft): 27,
            int(Qt.Key.Key_Backslash): 28,
            int(Qt.Key.Key_BracketRight): 29,
            int(Qt.Key.Key_AsciiCircum): 30,
            int(Qt.Key.Key_Underscore): 31,
            int(Qt.Key.Key_Question): 127,
        }
        if key in ctrl_codes:
            return bytes([ctrl_codes[key]])

    if text:
        if text in ("\r", "\n"):
            return b"\r"
        try:
            payload = text.encode("utf-8")
        except UnicodeEncodeError:
            return None
        if alt:
            payload = b"\x1b" + payload
        return payload
    return None


class TerminalView(QWidget):
    """ANSI terminal widget with scrollback, selection and raw key input."""

    data_out = Signal(object)
    size_changed = Signal(int, int)

    PAD = 6

    def __init__(self, theme: str = "dark", parent=None) -> None:
        super().__init__(parent)
        self._theme_name = theme if theme in THEMES else "dark"
        self.screen = TerminalScreen(80, 24)
        self.screen.response = self._send_response
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._scroll = 0
        self._selection: Optional[Tuple[int, int]] = None
        self._selection_focus: Optional[Tuple[int, int]] = None
        self._selecting = False
        self._cell_w = 8
        self._cell_h = 14
        self._rows = 24
        self._cols = 80
        self._cursor_on = True
        self._blink = QTimer(self)
        self._blink.setInterval(600)
        self._blink.timeout.connect(self._toggle_cursor)
        self._blink.start()
        self.setFont(mono_font())
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent, True)
        self.setAttribute(Qt.WidgetAttribute.WA_InputMethodEnabled, True)
        self.setCursor(Qt.CursorShape.IBeamCursor)
        self.setMinimumSize(320, 160)
        self._font_bold = QFont(self.font())
        self._font_bold.setBold(True)
        self._apply_theme()

    # -- configuration ---------------------------------------------------

    def _apply_theme(self) -> None:
        colors = THEMES[self._theme_name]
        self._bg = QColor(colors["input"])
        self._fg = QColor(colors["text1"])
        self._muted = QColor(colors["text3"])
        self._selection_bg = QColor(colors["sel"])
        self._cursor_bg = QColor(colors["accent_text"])
        self._cursor_fg = QColor(colors["bg"])
        palette = _DARK_ANSI if self._theme_name == "dark" else _LIGHT_ANSI
        self._ansi = {name: QColor(value) for name, value in palette.items()}
        self._ansi.update(
            {
                "default": self._fg,
            }
        )
        self.update()

    def set_theme(self, theme: str) -> None:
        if theme not in THEMES or theme == self._theme_name:
            return
        self._theme_name = theme
        self._apply_theme()

    def set_font(self, font: QFont) -> None:
        super().setFont(font)
        self._font_bold = QFont(font)
        self._font_bold.setBold(True)
        self._measure()
        self._sync_size()
        self.update()

    def _measure(self) -> None:
        metrics: QFontMetrics = self.fontMetrics()
        self._cell_w = max(1, metrics.horizontalAdvance("M"))
        self._cell_h = max(1, metrics.height())

    def terminal_size(self) -> Tuple[int, int]:
        """Return ``(rows, columns)`` for the remote PTY setup command."""
        return max(4, self._rows), max(20, self._cols)

    def _sync_size(self) -> None:
        self._measure()
        cols = max(20, (max(1, self.width() - self.PAD * 2)) // self._cell_w)
        rows = max(4, (max(1, self.height() - self.PAD * 2)) // self._cell_h)
        if cols == self._cols and rows == self._rows:
            return
        self._cols, self._rows = cols, rows
        self.screen.resize(rows, cols)
        self._scroll = min(self._scroll, len(self.screen.history))
        self.size_changed.emit(rows, cols)
        self.update()

    # -- process / screen -------------------------------------------------

    def reset_session(self) -> None:
        self._decoder.reset()
        self.screen = TerminalScreen(self._cols, self._rows)
        self.screen.response = self._send_response
        self._scroll = 0
        self._selection = None
        self._selection_focus = None
        self._selecting = False
        self._cursor_on = True
        self.update()

    def clear_view(self) -> None:
        self.screen.history.clear()
        self.screen._erase_display(2)
        self.screen.cursor_x = 0
        self.screen.cursor_y = 0
        self._scroll = 0
        self._selection = None
        self._selection_focus = None
        self.update()

    def feed(self, data: bytes) -> None:
        if not data:
            return
        text = self._decoder.decode(bytes(data))
        if not text:
            return
        self.screen.feed(text)
        max_scroll = len(self.screen.history)
        if self._scroll > max_scroll:
            self._scroll = max_scroll
        self._cursor_on = True
        self.update()

    def feed_text(self, text: str) -> None:
        self.screen.feed(text)
        self.update()

    def _send_response(self, text: str) -> None:
        self.data_out.emit(text.encode("utf-8", errors="replace"))

    # -- keyboard ---------------------------------------------------------

    def _emit(self, data: Optional[bytes], jump_to_bottom: bool = True) -> bool:
        if not data:
            return False
        self.data_out.emit(data)
        if jump_to_bottom and self._scroll:
            self._scroll = 0
        self._cursor_on = True
        self.update()
        return True

    def interrupt(self) -> None:
        self._emit(b"\x03", jump_to_bottom=True)

    def paste_clipboard(self) -> None:
        text = QApplication.clipboard().text()
        if text:
            self._emit(text.replace("\r\n", "\n").encode("utf-8"))

    def copy_selection(self) -> None:
        text = self.selection_text()
        if not text:
            text = "\n".join(self._visible_lines()).rstrip("\n")
        if text:
            QApplication.clipboard().setText(text)

    def _toggle_cursor(self) -> None:
        if self.hasFocus():
            self._cursor_on = not self._cursor_on
            self.update()

    def focusNextPrevChild(self, next: bool) -> bool:  # noqa: N802 (Qt API)
        # Tab and Shift+Tab belong to the remote terminal, not to focus
        # traversal; otherwise interactive completion is unreachable.
        if self.hasFocus():
            return False
        return super().focusNextPrevChild(next)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        mods = int(event.modifiers().value)
        ctrl = bool(mods & Qt.KeyboardModifier.ControlModifier.value)
        shift = bool(mods & Qt.KeyboardModifier.ShiftModifier.value)
        key = int(event.key())

        if ctrl and shift and key == int(Qt.Key.Key_C):
            self.copy_selection()
            event.accept()
            return
        if ctrl and shift and key == int(Qt.Key.Key_V):
            self.paste_clipboard()
            event.accept()
            return
        if ctrl and key == int(Qt.Key.Key_Insert):
            self.copy_selection()
            event.accept()
            return
        if shift and key == int(Qt.Key.Key_Insert):
            self.paste_clipboard()
            event.accept()
            return

        # Local scrollback shortcuts.  Plain PageUp/PageDown still go to the
        # remote program, as terminal users expect.
        if shift and key in (int(Qt.Key.Key_PageUp), int(Qt.Key.Key_PageDown)):
            if key == int(Qt.Key.Key_PageUp):
                self._scroll_by(self._rows - 2)
            else:
                self._scroll_by(-(self._rows - 2))
            event.accept()
            return
        if ctrl and shift and key in (int(Qt.Key.Key_Home), int(Qt.Key.Key_End)):
            self._scroll = len(self.screen.history) if key == int(Qt.Key.Key_Home) else 0
            self.update()
            event.accept()
            return

        if self._emit(key_to_bytes(event.key(), event.text(), mods)):
            event.accept()
            return
        super().keyPressEvent(event)

    def inputMethodEvent(self, event) -> None:  # noqa: N802 (Qt API)
        text = event.commitString()
        if text:
            self._emit(text.encode("utf-8"))
        event.accept()

    # -- scrolling / selection -------------------------------------------

    def _scroll_by(self, lines: int) -> None:
        total = len(self.screen.history)
        self._scroll = _clamp(self._scroll + lines, 0, total)
        self.update()

    def wheelEvent(self, event) -> None:  # noqa: N802 (Qt API)
        delta = event.angleDelta().y()
        if delta:
            self._scroll_by(int(delta / 120.0) * 3)
            event.accept()
            return
        super().wheelEvent(event)

    def _view_start(self) -> int:
        return max(0, len(self.screen.history) - self._scroll)

    def _row_at(self, index: int) -> Optional[Sequence[Cell]]:
        history = self.screen.history
        if index < 0:
            return None
        if index < len(history):
            return history[index]
        y = index - len(history)
        if 0 <= y < self.screen.lines:
            return self.screen.buffer[y]
        return None

    def _visible_lines(self) -> List[str]:
        lines = []
        start = self._view_start()
        for row in range(self._rows):
            cells = self._row_at(start + row)
            if cells is None:
                lines.append("")
            else:
                lines.append("".join(cell.ch for cell in cells).rstrip())
        return lines

    def _cell_at(self, point: QPoint) -> Optional[Tuple[int, int]]:
        row = (point.y() - self.PAD) // self._cell_h
        col = (point.x() - self.PAD) // self._cell_w
        if row < 0 or row >= self._rows:
            return None
        return (self._view_start() + int(row), _clamp(int(col), 0, self._cols - 1))

    def mousePressEvent(self, event) -> None:  # noqa: N802 (Qt API)
        if event.button() == Qt.MouseButton.LeftButton:
            self.setFocus()
            cell = self._cell_at(event.position().toPoint())
            if cell is not None:
                self._selection = cell
                self._selection_focus = cell
                self._selecting = True
                self.update()
                event.accept()
                return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:  # noqa: N802 (Qt API)
        if self._selecting:
            cell = self._cell_at(event.position().toPoint())
            if cell is not None:
                self._selection_focus = cell
                self.update()
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 (Qt API)
        if event.button() == Qt.MouseButton.LeftButton and self._selecting:
            self._selecting = False
            if self._selection == self._selection_focus:
                self._selection = None
                self._selection_focus = None
            self.update()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event) -> None:  # noqa: N802 (Qt API)
        if event.button() == Qt.MouseButton.LeftButton:
            cell = self._cell_at(event.position().toPoint())
            if cell is not None:
                line = cell[0]
                self._selection = (line, 0)
                self._selection_focus = (line, self._cols - 1)
                self._selecting = False
                self.update()
                event.accept()
                return
        super().mouseDoubleClickEvent(event)

    def _selection_order(self):
        if self._selection is None or self._selection_focus is None:
            return None
        a, b = self._selection, self._selection_focus
        return (a, b) if a <= b else (b, a)

    def selection_text(self) -> str:
        order = self._selection_order()
        if order is None:
            return ""
        (start_line, start_col), (end_line, end_col) = order
        if start_line == end_line and start_col == end_col:
            return ""
        lines: List[str] = []
        for line in range(start_line, end_line + 1):
            cells = self._row_at(line)
            if cells is None:
                continue
            first = start_col if line == start_line else 0
            last = end_col + 1 if line == end_line else len(cells)
            text = "".join(cell.ch for cell in cells[first:last])
            lines.append(text.rstrip())
        return "\n".join(lines).rstrip("\n")

    def _is_selected(self, line: int, col: int, order) -> bool:
        if order is None:
            return False
        (start_line, start_col), (end_line, end_col) = order
        if line < start_line or line > end_line:
            return False
        if line == start_line and col < start_col:
            return False
        if line == end_line and col > end_col:
            return False
        return True

    # -- painting ---------------------------------------------------------

    def _resolve_color(self, value, default: QColor, bold: bool = False) -> QColor:
        if value is None:
            return default
        if isinstance(value, QColor):
            return value
        if isinstance(value, int):
            return self._ansi_256(value)
        if isinstance(value, tuple) and len(value) == 3:
            return QColor(*value)
        text = str(value)
        if text == "default":
            return default
        if bold and text in _ANSI_NAMES:
            text = "bright" + text
        return self._ansi.get(text, default)

    def _ansi_256(self, number: int) -> QColor:
        if number < 0:
            return self._fg
        if number < 16:
            names = _ANSI_NAMES + _BRIGHT_NAMES
            return self._ansi.get(names[number], self._fg)
        if number < 232:
            level = [0, 95, 135, 175, 215, 255]
            index = number - 16
            red = level[(index // 36) % 6]
            green = level[(index // 6) % 6]
            blue = level[index % 6]
            return QColor(red, green, blue)
        grey = 8 + (number - 232) * 10
        return QColor(grey, grey, grey)

    def _cell_colors(self, cell: Cell, selected: bool = False):
        fg = self._resolve_color(cell.fg, self._fg, cell.bold)
        bg = self._resolve_color(cell.bg, self._bg)
        if cell.reverse:
            fg, bg = bg, fg
        if selected:
            bg = self._selection_bg
        return fg, bg

    def paintEvent(self, event) -> None:  # noqa: N802 (Qt API)
        painter = QPainter(self)
        painter.fillRect(self.rect(), self._bg)
        painter.setFont(self.font())
        order = self._selection_order()
        start = self._view_start()
        for row in range(self._rows):
            line_no = start + row
            cells = self._row_at(line_no)
            y = self.PAD + row * self._cell_h
            if cells is None:
                continue
            run_start = 0
            run_end = 0
            run_text = ""
            run_cell: Optional[Cell] = None
            run_selected = False

            def flush(end_x: int) -> None:
                nonlocal run_text, run_cell, run_selected
                if run_cell is None or not run_text:
                    run_text = ""
                    run_cell = None
                    return
                fg, bg = self._cell_colors(run_cell, run_selected)
                width = max(1, end_x - run_start) * self._cell_w
                if bg != self._bg:
                    painter.fillRect(
                        QRectF(
                            self.PAD + run_start * self._cell_w,
                            y,
                            width,
                            self._cell_h,
                        ),
                        bg,
                    )
                painter.setFont(self._font_bold if run_cell.bold else self.font())
                painter.setPen(fg)
                painter.drawText(
                    QRectF(
                        self.PAD + run_start * self._cell_w,
                        y,
                        width,
                        self._cell_h,
                    ),
                    int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                    run_text,
                )
                if run_cell.underline:
                    pen = QPen(fg)
                    pen.setWidth(1)
                    painter.setPen(pen)
                    base = y + self._cell_h - 2
                    painter.drawLine(
                        int(self.PAD + run_start * self._cell_w),
                        int(base),
                        int(self.PAD + end_x * self._cell_w),
                        int(base),
                    )
                run_text = ""
                run_cell = None
                run_selected = False

            for x in range(self._cols):
                cell = cells[x] if x < len(cells) else BLANK
                if cell.ch == "":
                    run_end = x + 1
                    continue
                selected = self._is_selected(line_no, x, order)
                if run_cell is None:
                    run_start = x
                    run_end = x + 1
                    run_text = cell.ch
                    run_cell = cell
                    run_selected = selected
                elif (
                    selected != run_selected
                    or cell.fg != run_cell.fg
                    or cell.bg != run_cell.bg
                    or cell.bold != run_cell.bold
                    or cell.underline != run_cell.underline
                    or cell.reverse != run_cell.reverse
                ):
                    flush(x)
                    run_start = x
                    run_end = x + 1
                    run_text = cell.ch
                    run_cell = cell
                    run_selected = selected
                else:
                    run_text += cell.ch
                    run_end = x + 1
            flush(run_end or self._cols)

        if (
            self.hasFocus()
            and self._cursor_on
            and self._scroll == 0
            and self.screen.cursor_visible
        ):
            cx = self.screen.cursor_x
            cy = self.screen.cursor_y
            if self.screen._wrap_pending:
                cx = self._cols - 1
            cx = _clamp(cx, 0, self._cols - 1)
            if 0 <= cy < self._rows:
                cell = self.screen.buffer[cy][cx]
                if cell.ch == "" and cx > 0:
                    cx -= 1
                    cell = self.screen.buffer[cy][cx]
                rect = QRectF(
                    self.PAD + cx * self._cell_w,
                    self.PAD + cy * self._cell_h,
                    self._cell_w,
                    self._cell_h,
                )
                painter.fillRect(rect, self._cursor_bg)
                if cell.ch:
                    painter.setFont(self.font())
                    painter.setPen(self._cursor_fg)
                    painter.drawText(
                        rect,
                        int(
                            Qt.AlignmentFlag.AlignLeft
                            | Qt.AlignmentFlag.AlignVCenter
                        ),
                        cell.ch,
                    )

        if self._scroll:
            painter.setPen(self._muted)
            painter.setFont(self.font())
            label = f"↑ {self._scroll}"
            metrics = painter.fontMetrics()
            painter.drawText(
                self.width() - metrics.horizontalAdvance(label) - self.PAD,
                self.PAD + metrics.ascent(),
                label,
            )

    # -- Qt events --------------------------------------------------------

    def resizeEvent(self, event) -> None:  # noqa: N802 (Qt API)
        super().resizeEvent(event)
        self._sync_size()

    def showEvent(self, event) -> None:  # noqa: N802 (Qt API)
        super().showEvent(event)
        self._sync_size()

    def focusInEvent(self, event) -> None:  # noqa: N802 (Qt API)
        super().focusInEvent(event)
        self._cursor_on = True
        self.update()

    def focusOutEvent(self, event) -> None:  # noqa: N802 (Qt API)
        super().focusOutEvent(event)
        self.update()
