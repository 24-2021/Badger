import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import QEvent, Qt  # noqa: E402
from PySide6.QtGui import QKeyEvent  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from src.terminal import TerminalScreen, TerminalView, key_to_bytes  # noqa: E402
from src.ui_theme import build_qss, mono_font  # noqa: E402


CTRL = int(Qt.KeyboardModifier.ControlModifier.value)
SHIFT = int(Qt.KeyboardModifier.ShiftModifier.value)
ALT = int(Qt.KeyboardModifier.AltModifier.value)


@pytest.mark.parametrize(
    "key,text,mods,expected",
    [
        (Qt.Key.Key_Return, "\r", 0, b"\r"),
        (Qt.Key.Key_Backspace, "", 0, b"\x7f"),
        (Qt.Key.Key_Backspace, "", CTRL, b"\x08"),
        (Qt.Key.Key_Tab, "\t", 0, b"\t"),
        (Qt.Key.Key_Tab, "", SHIFT, b"\x1b[Z"),
        (Qt.Key.Key_Escape, "", 0, b"\x1b"),
        (Qt.Key.Key_Up, "", 0, b"\x1b[A"),
        (Qt.Key.Key_Left, "", CTRL, b"\x1b[1;5D"),
        (Qt.Key.Key_Home, "", 0, b"\x1b[H"),
        (Qt.Key.Key_End, "", CTRL, b"\x1b[1;5F"),
        (Qt.Key.Key_Delete, "", 0, b"\x1b[3~"),
        (Qt.Key.Key_F1, "", 0, b"\x1bOP"),
        (Qt.Key.Key_F12, "", 0, b"\x1b[24~"),
        (Qt.Key.Key_C, "\x03", CTRL, b"\x03"),
        (Qt.Key.Key_D, "\x04", CTRL, b"\x04"),
        (Qt.Key.Key_Z, "\x1a", CTRL, b"\x1a"),
        (Qt.Key.Key_BracketLeft, "", CTRL, b"\x1b"),
        (Qt.Key.Key_X, "x", ALT, b"\x1bx"),
        (Qt.Key.Key_A, "a", 0, b"a"),
        (Qt.Key.Key_unknown, "", 0, None),
    ],
)
def test_key_to_bytes(key, text, mods, expected):
    assert key_to_bytes(int(key), text, mods) == expected


def test_screen_ansi_and_cells():
    screen = TerminalScreen(columns=30, lines=6)
    screen.feed("plain\r\n\x1b[31mred\x1b[0m")
    assert screen.display()[0].startswith("plain")
    assert screen.display()[1].startswith("red")
    assert screen.buffer[1][0].fg == "red"
    screen.feed("\x1b[1;44mB\x1b[0m")
    assert screen.buffer[1][3].bold is True
    assert screen.buffer[1][3].bg == "blue"
    screen.feed("\x1b[38;5;196mX\x1b[0m\x1b[38;2;1;2;3mY")
    assert screen.buffer[1][4].fg == 196
    assert screen.buffer[1][5].fg == (1, 2, 3)


def test_cursor_movement_and_erase():
    screen = TerminalScreen(columns=20, lines=5)
    screen.feed("abc\r\nxyz\x1b[1;1H\x1b[K")
    assert screen.display()[0].strip() == ""
    assert screen.display()[1].startswith("xyz")
    screen.feed("\x1b[2;4H\x1b[2CQ")
    assert screen.display()[1].startswith("xyz  Q")
    screen.feed("\x1b[2J")
    assert not any(line.strip() for line in screen.display())


def test_scrollback_and_resize():
    screen = TerminalScreen(columns=10, lines=4)
    for index in range(8):
        screen.feed(f"{index}\r\n")
    assert len(screen.history) > 0
    assert "".join(cell.ch for cell in screen.history[0]).strip() == "0"
    kept = screen.display()[0].strip()
    screen.resize(4, 10)
    assert len(screen._buffer) == 4
    assert kept == screen.display()[0].strip()


def test_resize_preserves_bottom_and_adds_history():
    screen = TerminalScreen(columns=10, lines=6)
    screen.feed("one\r\ntwo\r\nthree\r\nfour\r\nfive")
    screen.resize(4, 10)
    assert [line.strip() for line in screen.display()] == [
        "three",
        "four",
        "five",
        "",
    ]
    assert "two" in [
        "".join(cell.ch for cell in row).strip() for row in screen.history
    ]


def test_alternate_screen_isolated():
    screen = TerminalScreen(columns=20, lines=5)
    screen.feed("main")
    screen.feed("\x1b[?1049hALT")
    assert screen.alt_screen is True
    assert screen.display()[0].startswith("ALT")
    assert "main" not in screen.display()[0]
    screen.feed("\x1b[?1049l")
    assert screen.alt_screen is False
    assert screen.display()[0].startswith("main")


def test_wide_and_combining_cells():
    screen = TerminalScreen(columns=20, lines=4)
    screen.feed("中Ae\u0301")
    assert screen.buffer[0][0].ch == "中"
    assert screen.buffer[0][1].ch == ""
    assert screen.buffer[0][2].ch == "A"
    assert screen.buffer[0][3].ch == "e\u0301"


def test_query_responses():
    screen = TerminalScreen(columns=20, lines=5)
    responses = []
    screen.response = responses.append
    screen.feed("\x1b[6n\x1b[?25l")
    assert responses == ["\x1b[1;1R"]
    assert screen.cursor_visible is False


def test_wrap_and_scroll_region():
    screen = TerminalScreen(columns=20, lines=5)
    screen.feed("01234567890123456789K")
    assert screen.display()[0].startswith("01234567890123456789")
    assert screen.display()[1].startswith("K")
    screen.feed("\x1b[2;4r\x1b[4;1H\n")
    assert screen.display()[0].startswith("01234567890123456789")
    assert len(screen.history) == 0


def test_terminal_view_feed_and_key_events():
    app = QApplication.instance() or QApplication([])
    view = TerminalView()
    view.resize(800, 400)
    view._sync_size()
    view.feed(b"hello")
    assert view.screen.display()[0].startswith("hello")

    sent = []
    view.data_out.connect(sent.append)
    view.keyPressEvent(
        QKeyEvent(
            QEvent.Type.KeyPress,
            Qt.Key.Key_Return,
            Qt.KeyboardModifier.NoModifier,
            "\r",
        )
    )
    view.keyPressEvent(
        QKeyEvent(
            QEvent.Type.KeyPress,
            Qt.Key.Key_C,
            Qt.KeyboardModifier.ControlModifier,
            "\x03",
        )
    )
    assert sent == [b"\r", b"\x03"]
    assert view.grab().size().width() > 0
    assert app is not None


def test_terminal_keeps_monospace_font_under_app_stylesheet():
    app = QApplication.instance() or QApplication([])
    view = TerminalView()
    view.setStyleSheet(build_qss("dark"))
    app.processEvents()
    assert view.font().family() == mono_font().family()


def test_selection_text_across_history():
    app = QApplication.instance() or QApplication([])
    view = TerminalView()
    view.resize(640, 360)
    view._sync_size()
    view.feed(b"first\r\nsecond")
    # Start from the current screen buffer: shrinking the screen may have
    # pushed blank rows into history before the widget was shown.
    start = len(view.screen.history)
    view._selection = (start, 0)
    view._selection_focus = (start + 1, 5)
    assert view.selection_text() == "first\nsecond"
    assert app is not None


def test_saved_cursor_restore_is_clamped_after_resize():
    screen = TerminalScreen(columns=30, lines=10)
    screen.feed("\x1b[8;1H\x1b[?1048h")
    screen.resize(4, 20)
    screen.feed("\x1b[?1048l")
    assert screen.cursor_y == 3
    screen.feed("ok")
    assert screen.display()[3].startswith("ok")
    screen.feed("\x1b[S")  # must not raise IndexError on stale margins


def test_insert_chars_clamps_absurd_count():
    screen = TerminalScreen(columns=20, lines=4)
    screen.feed("\x1b[999999999@")
    assert len(screen.buffer[0]) == 20


def test_resize_while_alt_screen_keeps_main_history_clean():
    screen = TerminalScreen(columns=20, lines=6)
    screen.feed("L1\r\nL2\r\nL3\r\nL4\r\nL5\r\nL6")
    screen.feed("\x1b[?1049h")
    screen.resize(4, 20)
    screen.feed("\x1b[?1049l")
    assert len(screen.history) == 0
    assert screen.display()[0].startswith("L3")


def test_combining_mark_attaches_to_last_cell_when_line_is_full():
    screen = TerminalScreen(columns=10, lines=4)
    screen.feed("1234567890\u0301")
    assert screen.buffer[0][9].ch == "0\u0301"
    assert screen.buffer[0][8].ch == "9"
