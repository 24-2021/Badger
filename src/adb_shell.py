"""Raw ADB shell transport for the embedded interactive terminal.

``adb shell`` on Windows reads its own stdin line by line, so keystrokes only
reach the device after Enter.  Talking to the local adb server directly over
its socket protocol preserves the PTY and forwards every byte as it is typed.

The transport uses the ``shell,v2,pty:`` service so the terminal can also
report window-size changes with ``kIdWindowSizeChange`` frames.  If the adb
server rejects v2 it reconnects once with the classic ``shell,pty:`` service.
"""
from __future__ import annotations

import os
import struct
from typing import Optional

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtNetwork import QAbstractSocket, QTcpSocket

_K_ID_STDIN = 0
_K_ID_STDOUT = 1
_K_ID_STDERR = 2
_K_ID_EXIT = 3
_K_ID_WINDOW_SIZE = 5
_MAX_FRAME = 1024 * 1024
_MAX_STDIN_CHUNK = 32 * 1024


class AdbShellSession(QObject):
    """One PTY-backed ``adb shell`` session over the adb server socket."""

    output = Signal(bytes)
    started = Signal()
    finished = Signal()
    failed = Signal(str)

    def __init__(self, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self._socket = QTcpSocket(self)
        self._socket.connected.connect(self._on_connected)
        self._socket.readyRead.connect(self._on_ready_read)
        self._socket.errorOccurred.connect(self._on_error)
        self._socket.disconnected.connect(self._on_disconnected)
        self._state = "idle"
        self._buffer = bytearray()
        self._v2_buffer = bytearray()
        self._command = ""
        self._serial = ""
        self._host = "127.0.0.1"
        self._port = 5037
        self._closed = False
        self._error = ""
        self._done = False
        self._retrying = False
        self._use_v2 = True
        self._exit_code: Optional[int] = None
        self._generation = 0
        self._rows = 24
        self._cols = 80

    # -- lifecycle -------------------------------------------------------

    @property
    def running(self) -> bool:
        return (
            self._state == "raw"
            and self._socket.state() == QAbstractSocket.SocketState.ConnectedState
        )

    @property
    def active(self) -> bool:
        """True while the handshake or the shell session is still alive."""
        return self._state in ("transport", "transport_ok", "service_ok", "raw")

    @property
    def supports_resize(self) -> bool:
        return self._use_v2

    def start(
        self, serial: str, command: str, rows: int = 24, cols: int = 80
    ) -> None:
        self.stop()
        self._generation += 1
        self._closed = False
        self._error = ""
        self._done = False
        self._retrying = False
        self._use_v2 = True
        self._exit_code = None
        self._buffer.clear()
        self._v2_buffer.clear()
        self._serial = serial
        self._command = command
        self._rows = max(1, int(rows))
        self._cols = max(1, int(cols))
        self._host = os.environ.get("ANDROID_ADB_SERVER_ADDRESS", "127.0.0.1")
        try:
            self._port = int(os.environ.get("ANDROID_ADB_SERVER_PORT", "5037"))
        except ValueError:
            self._port = 5037
        self._connect()

    def _connect(self) -> None:
        self._state = "transport"
        self._socket.connectToHost(self._host, self._port)

    def stop(self) -> None:
        self._generation += 1
        self._closed = True
        self._done = True
        self._state = "idle"
        self._buffer.clear()
        self._v2_buffer.clear()
        if self._socket.state() != QAbstractSocket.SocketState.UnconnectedState:
            self._socket.abort()

    def write(self, data: bytes) -> bool:
        if not self.running or not data:
            return False
        if not self._use_v2:
            return self._socket.write(data) == len(data)
        for offset in range(0, len(data), _MAX_STDIN_CHUNK):
            chunk = data[offset : offset + _MAX_STDIN_CHUNK]
            self._send_frame(_K_ID_STDIN, chunk)
        return True

    def resize(self, rows: int, cols: int) -> bool:
        """Tell adbd the new PTY size (shell v2 only)."""
        self._rows = max(1, int(rows))
        self._cols = max(1, int(cols))
        if not self.running or not self._use_v2:
            return False
        self._send_window_size()
        return True

    # -- adb protocol ----------------------------------------------------

    def _request(self, payload: bytes) -> None:
        self._socket.write(("%04x" % len(payload)).encode("ascii") + payload)

    def _send_frame(self, frame_id: int, payload: bytes) -> None:
        header = bytes((frame_id,)) + struct.pack("<I", len(payload))
        self._socket.write(header + payload)

    def _send_window_size(self) -> None:
        payload = f"{self._rows}x{self._cols},0x0".encode("ascii")
        self._send_frame(_K_ID_WINDOW_SIZE, payload)

    def _on_connected(self) -> None:
        if self._state != "transport":
            return
        self._request(f"host:transport:{self._serial}".encode("utf-8"))
        self._state = "transport_ok"

    def _on_ready_read(self) -> None:
        data = bytes(self._socket.readAll())
        if not data:
            return
        if self._state == "raw":
            if self._use_v2:
                self._consume_frames(data)
            else:
                self.output.emit(data)
            return
        self._buffer.extend(data)
        self._consume()

    def _consume(self) -> None:
        while self._state in ("transport_ok", "service_ok") and len(self._buffer) >= 4:
            status = bytes(self._buffer[:4])
            del self._buffer[:4]
            if status == b"OKAY":
                if self._state == "transport_ok":
                    service = (
                        b"shell,v2,pty:" if self._use_v2 else b"shell,pty:"
                    ) + self._command.encode("utf-8")
                    self._request(service)
                    self._state = "service_ok"
                    continue
                self._state = "raw"
                if self._use_v2:
                    self._send_window_size()
                self.started.emit()
                if self._buffer:
                    data = bytes(self._buffer)
                    self._buffer.clear()
                    if self._use_v2:
                        self._consume_frames(data)
                    else:
                        self.output.emit(data)
                return
            if status == b"FAIL":
                message = self._take_fail_message()
                if message is None:
                    return
                if self._state == "service_ok" and self._use_v2:
                    self._retry_legacy()
                    return
                self._fail(message)
                return
            self._fail(f"adb protocol error: {status!r}")
            return

    def _take_fail_message(self) -> Optional[str]:
        if len(self._buffer) < 4:
            self._buffer[:0] = b"FAIL"
            return None
        try:
            size = int(bytes(self._buffer[:4]), 16)
        except ValueError:
            size = 0
        if len(self._buffer) < 4 + size:
            self._buffer[:0] = b"FAIL"
            return None
        del self._buffer[:4]
        message = bytes(self._buffer[:size]).decode("utf-8", "replace")
        del self._buffer[:size]
        return message or "adb server rejected the request"

    def _retry_legacy(self) -> None:
        """Old adb servers reject ``shell,v2``; reconnect once with ``shell,pty``."""
        self._use_v2 = False
        self._retrying = True
        generation = self._generation
        self._buffer.clear()
        self._v2_buffer.clear()
        self._socket.abort()
        QTimer.singleShot(0, lambda: self._reconnect_legacy(generation))

    def _reconnect_legacy(self, generation: int) -> None:
        if self._closed or generation != self._generation:
            return
        self._retrying = False
        self._connect()

    def _consume_frames(self, data: bytes) -> None:
        self._v2_buffer.extend(data)
        while len(self._v2_buffer) >= 5:
            frame_id = self._v2_buffer[0]
            size = struct.unpack("<I", bytes(self._v2_buffer[1:5]))[0]
            if size > _MAX_FRAME:
                self._fail("adb shell frame too large")
                return
            if len(self._v2_buffer) < 5 + size:
                return
            payload = bytes(self._v2_buffer[5 : 5 + size])
            del self._v2_buffer[: 5 + size]
            if frame_id in (_K_ID_STDOUT, _K_ID_STDERR):
                if payload:
                    self.output.emit(payload)
            elif frame_id == _K_ID_EXIT:
                self._exit_code = payload[0] if payload else 0
                self._finish()

    def _finish(self) -> None:
        if self._done or self._closed:
            return
        self._done = True
        self._state = "idle"
        self._socket.abort()
        self.finished.emit()

    def _fail(self, message: str) -> None:
        if self._done or self._closed:
            return
        self._done = True
        self._state = "idle"
        self._error = message
        self._socket.abort()
        self.failed.emit(message)

    def _on_error(self, error) -> None:
        if self._closed or self._done or self._retrying:
            return
        if self._state == "raw":
            self._finish()
            return
        self._fail(self._socket.errorString() or "adb server connection failed")

    def _on_disconnected(self) -> None:
        if self._closed or self._done or self._retrying:
            return
        if self._state == "raw":
            self._finish()
            return
        self._fail("adb server connection closed")
