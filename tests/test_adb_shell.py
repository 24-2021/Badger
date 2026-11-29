"""Protocol tests for the raw ADB shell transport."""
import struct
import time

import pytest
from PySide6.QtCore import QObject, QTimer
from PySide6.QtNetwork import QHostAddress, QTcpServer, QTcpSocket
from PySide6.QtWidgets import QApplication

from src.adb_shell import AdbShellSession


class FakeAdbServer(QObject):
    """Minimal adb server: transport, shell v2 framing and legacy fallback."""

    def __init__(self, fail_transport: bool = False, reject_v2: bool = False):
        super().__init__()
        self.fail_transport = fail_transport
        self.reject_v2 = reject_v2
        self.requests: list[bytes] = []
        self.received = bytearray()
        self.raw = bytearray()
        self.raw_mode = False
        self.sockets: list[QTcpSocket] = []
        self.server = QTcpServer(self)
        assert self.server.listen(QHostAddress(QHostAddress.SpecialAddress.LocalHost), 0)
        self.server.newConnection.connect(self._accept)

    @property
    def port(self) -> int:
        return int(self.server.serverPort())

    def _accept(self) -> None:
        sock = self.server.nextPendingConnection()
        if sock is None:
            return
        self.sockets.append(sock)
        sock.readyRead.connect(lambda s=sock: self._read(s))

    def _read(self, sock: QTcpSocket) -> None:
        buf = bytes(sock.readAll())
        if self.raw_mode:
            self.raw.extend(buf)
            return
        self.received.extend(buf)
        data = bytes(self.received)
        while len(data) >= 4:
            try:
                size = int(data[:4], 16)
            except ValueError:
                return
            if len(data) < 4 + size:
                return
            payload = data[4 : 4 + size]
            self.received = bytearray(data[4 + size :])
            data = bytes(self.received)
            self._handle(sock, payload)

    def _handle(self, sock: QTcpSocket, payload: bytes) -> None:
        self.requests.append(payload)
        if payload.startswith(b"host:transport:"):
            if self.fail_transport:
                self._fail(sock, "device offline")
            else:
                sock.write(b"OKAY")
            return
        if payload.startswith(b"shell,v2,pty:"):
            if self.reject_v2:
                self._fail(sock, "unknown service")
                return
            sock.write(b"OKAY")
            self.raw_mode = True
            QTimer.singleShot(0, lambda: sock.write(v2_frame(1, b"fake:/ # ")))
            return
        if payload.startswith(b"shell,pty:"):
            sock.write(b"OKAY")
            self.raw_mode = True
            QTimer.singleShot(0, lambda: sock.write(b"fake:/ # "))
            return
        self._fail(sock, "unknown service")

    @staticmethod
    def _fail(sock: QTcpSocket, message: str) -> None:
        body = message.encode()
        sock.write(b"FAIL" + f"{len(body):04x}".encode() + body)

    def close(self) -> None:
        for sock in self.sockets:
            sock.abort()
        self.sockets.clear()
        self.server.close()


def v2_frame(frame_id: int, payload: bytes) -> bytes:
    return bytes((frame_id,)) + struct.pack("<I", len(payload)) + payload


def v2_frames(data: bytes) -> list[tuple[int, bytes]]:
    frames = []
    offset = 0
    while len(data) - offset >= 5:
        frame_id = data[offset]
        size = struct.unpack("<I", data[offset + 1 : offset + 5])[0]
        if len(data) - offset < 5 + size:
            break
        frames.append((frame_id, data[offset + 5 : offset + 5 + size]))
        offset += 5 + size
    return frames


def _app() -> QApplication:
    return QApplication.instance() or QApplication([])


def _spin(app: QApplication, predicate, timeout: float = 3.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.005)
    return False


@pytest.fixture
def server(monkeypatch):
    _app()
    fake = FakeAdbServer()
    monkeypatch.setenv("ANDROID_ADB_SERVER_ADDRESS", "127.0.0.1")
    monkeypatch.setenv("ANDROID_ADB_SERVER_PORT", str(fake.port))
    yield fake
    fake.close()


def test_transport_shell_and_byte_forwarding(server):
    app = _app()
    outputs: list[bytes] = []
    session = AdbShellSession()
    session.output.connect(outputs.append)
    started = []
    session.started.connect(lambda: started.append(True))
    session.start("emulator-5554", "exec /system/bin/sh -i")
    assert _spin(app, lambda: bool(started)), "session never started"
    assert server.requests[0] == b"host:transport:emulator-5554"
    assert server.requests[1] == b"shell,v2,pty:exec /system/bin/sh -i"
    assert _spin(app, lambda: b"fake:/ # " in b"".join(outputs))
    assert session.supports_resize

    # The initial PTY size is sent as a v2 window-size frame.
    assert _spin(
        app,
        lambda: (5, b"24x80,0x0") in v2_frames(bytes(server.raw)),
    )

    session.write(b"echo hi\r")
    assert _spin(
        app,
        lambda: (0, b"echo hi\r") in v2_frames(bytes(server.raw)),
    )

    assert session.resize(40, 111)
    assert _spin(
        app,
        lambda: (5, b"40x111,0x0") in v2_frames(bytes(server.raw)),
    )

    session.stop()
    assert not session.running


def test_fail_response_is_reported(monkeypatch):
    _app()
    fake = FakeAdbServer(fail_transport=True)
    monkeypatch.setenv("ANDROID_ADB_SERVER_ADDRESS", "127.0.0.1")
    monkeypatch.setenv("ANDROID_ADB_SERVER_PORT", str(fake.port))
    app = _app()
    session = AdbShellSession()
    errors: list[str] = []
    session.failed.connect(errors.append)
    try:
        session.start("dead", "id")
        assert _spin(app, lambda: bool(errors))
        assert "device offline" in errors[0]
        assert not session.running
    finally:
        session.stop()
        fake.close()


def test_stderr_and_exit_frames(server):
    app = _app()
    session = AdbShellSession()
    outputs = []
    finished = []
    session.output.connect(outputs.append)
    session.finished.connect(lambda: finished.append(True))
    session.start("emulator-5554", "id")
    assert _spin(app, lambda: session.running)
    sock = server.sockets[-1]
    sock.write(v2_frame(2, b"error text\n"))
    sock.write(v2_frame(3, b"\x00"))
    assert _spin(app, lambda: bool(finished))
    assert b"error text\n" in b"".join(outputs)
    assert not session.running


def test_v2_rejection_falls_back_to_legacy_shell(monkeypatch):
    _app()
    fake = FakeAdbServer(reject_v2=True)
    monkeypatch.setenv("ANDROID_ADB_SERVER_ADDRESS", "127.0.0.1")
    monkeypatch.setenv("ANDROID_ADB_SERVER_PORT", str(fake.port))
    app = _app()
    session = AdbShellSession()
    started = []
    session.started.connect(lambda: started.append(True))
    try:
        session.start("emulator-5554", "id")
        assert _spin(app, lambda: bool(started), timeout=5.0)
        assert not session.supports_resize
        assert b"shell,v2,pty:id" in fake.requests
        assert b"shell,pty:id" in fake.requests
    finally:
        session.stop()
        fake.close()


def test_remote_close_finishes_without_error(server):
    app = _app()
    session = AdbShellSession()
    started = []
    finished = []
    errors = []
    session.started.connect(lambda: started.append(True))
    session.finished.connect(lambda: finished.append(True))
    session.failed.connect(errors.append)
    session.start("emulator-5554", "id")
    assert _spin(app, lambda: bool(started))
    server.close()
    assert _spin(app, lambda: bool(finished))
    assert not errors


def test_stop_before_connect_is_quiet(server):
    app = _app()
    session = AdbShellSession()
    errors = []
    finished = []
    session.failed.connect(errors.append)
    session.finished.connect(lambda: finished.append(True))
    session.start("emulator-5554", "id")
    session.stop()
    assert _spin(app, lambda: not session.running, timeout=0.5)
    assert not errors
    assert not finished
