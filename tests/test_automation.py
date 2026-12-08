import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.automation import (
    AutomationError,
    AutomationSession,
    EventBuffer,
    _asset_for_abi,
    deploy_frida_server,
    frida_server_assets,
)
from src.adb import AdbError


def test_event_buffer_cursor_and_limit():
    buffer = EventBuffer(maxlen=5)
    for index in range(4):
        buffer.add({"kind": "http", "index": index})
    first = buffer.poll(0, 2)
    assert first["returned"] == 2
    assert first["remaining"] == 2
    assert first["cursor"] == 4
    assert [event["index"] for event in first["events"]] == [0, 1]

    second = buffer.poll(first["cursor"], 10)
    assert second["events"] == []
    assert second["returned"] == 0
    assert second["cursor"] == 4


def test_event_buffer_bounded_and_clear():
    buffer = EventBuffer(maxlen=2)
    buffer.add({"kind": "a"})
    buffer.add({"kind": "b"})
    buffer.add({"kind": "c"})
    assert buffer.size == 2
    assert [event["kind"] for event in buffer.poll(0)["events"]] == ["b", "c"]
    buffer.clear()
    assert buffer.size == 0


def test_frida_assets_and_abi_mapping():
    assets = frida_server_assets()
    assert assets
    assert any(item["abi"] == "x86_64" for item in assets)
    assert any(item["abi"] == "arm64" for item in assets)
    selected = _asset_for_abi("x86_64")
    assert selected and selected.endswith(".xz")
    assert _asset_for_abi("arm64-v8a") and _asset_for_abi("arm64-v8a").endswith("arm64.xz")
    assert _asset_for_abi("mips") is None


class _NoRootAdb:
    adb_path = sys.executable
    serial = "serial"

    def __init__(self):
        self.pushed = False

    def frida_server(self):
        return False, "frida-server 未运行"

    def getprop(self, name):
        return "arm64-v8a"

    def run(self, *args, timeout=None):
        raise AdbError("adbd cannot run as root in production builds")

    def shell(self, command, timeout=None):
        if command == "id":
            return "uid=2000(shell)"
        raise AdbError("su: inaccessible or not found")

    def push(self, local, remote, timeout=300):
        self.pushed = True
        raise AssertionError("must not push without root")


def test_frida_deploy_rejects_unrooted_device():
    adb = _NoRootAdb()
    with pytest.raises(AutomationError, match="设备未 root"):
        deploy_frida_server(adb)
    assert adb.pushed is False


class _RootAdb:
    adb_path = sys.executable
    serial = "serial"

    def __init__(self):
        self.started = False
        self.commands = []
        self.pushed = b""
        self.remote = ""

    def frida_server(self):
        return self.started, "frida-server 运行中" if self.started else "frida-server 未运行"

    def getprop(self, name):
        return "arm64-v8a"

    def run(self, *args, timeout=None):
        return "restarting adbd as root"

    def shell(self, command, timeout=None):
        self.commands.append(command)
        if command == "id":
            return "uid=0(root)"
        if "frida-server >/dev/null 2>&1 &" in command:
            self.started = True
        return ""

    def push(self, local, remote, timeout=300):
        with open(local, "rb") as handle:
            self.pushed = handle.read()
        self.remote = remote


def test_frida_deploy_extracts_pushes_and_starts(monkeypatch, tmp_path):
    import lzma

    import src.automation as automation

    asset = tmp_path / "frida-server-test.xz"
    with lzma.open(asset, "wb") as handle:
        handle.write(b"fake-frida-server")
    monkeypatch.setattr(automation, "BASE_DIR", str(tmp_path))
    monkeypatch.setattr(automation, "_asset_for_abi", lambda abi: str(asset))
    adb = _RootAdb()
    result = deploy_frida_server(adb)
    assert result["started"] is True
    assert result["root"] == "root"
    assert adb.pushed == b"fake-frida-server"
    assert adb.remote == "/data/local/tmp/frida-server"
    assert "chmod 755 /data/local/tmp/frida-server" in adb.commands


def test_status_without_device_is_safe(tmp_path):
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path))
    try:
        status = session.status()
        assert status["name"] == "Badger"
        assert status["version"] == "1.3.8"
        assert status["adb_path"] == sys.executable
        assert isinstance(status["devices"], list)
        assert isinstance(status["frida_server_assets"], list)
        assert status["capture_events"] == 0
        assert status["selected_serial"] == ""
    finally:
        session.close()


def test_hooks_and_capture_are_available(tmp_path):
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path))
    try:
        hooks = session.hooks()
        names = {item["filename"] for item in hooks["hooks"]}
        assert "http_trace.js" in names
        assert "universal_ssl_bypass.js" in names
        poll = session.capture_poll()
        assert poll["events"] == []
        assert poll["active"] is False
    finally:
        session.close()


def test_invalid_package_rejected(tmp_path):
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path))
    try:
        with pytest.raises(Exception):
            session.app_details("../../bad package")
        with pytest.raises(Exception):
            session.pull_apks("")
    finally:
        session.close()


class _FakeDevice:
    def __init__(self, serial, state="device"):
        self.serial = serial
        self.state = state

    @property
    def online(self):
        return self.state == "device"


def _patch_devices(monkeypatch, devices):
    import src.automation as automation

    class FakeAdb:
        def __init__(self, path, serial=""):
            self.path = path
            self.serial = serial

        def devices(self):
            return devices

        def getprop(self, name):
            return "1" if name == "sys.boot_completed" else ""

        def device_summary(self):
            return {"model": "Pixel", "android": "14", "abi": "x86_64"}

    monkeypatch.setattr(automation, "Adb", FakeAdb)
    return automation


def test_wait_emulator_uses_requested_serial_not_first(monkeypatch, tmp_path):
    automation = _patch_devices(
        monkeypatch,
        [_FakeDevice("emulator-5554"), _FakeDevice("emulator-5556")],
    )
    seen = []
    monkeypatch.setattr(
        automation,
        "emulator_avd_name",
        lambda adb: seen.append(adb.serial) or "badger-api34",
    )
    session = AutomationSession(adb_path="adb", analysis_dir=str(tmp_path))
    try:
        result = session.wait_emulator(
            timeout=10, serial="emulator-5556", avd="badger-api34"
        )
        assert result["serial"] == "emulator-5556"
        assert result["booted"] is True
        assert seen == ["emulator-5556"]
        assert session.serial == "emulator-5556"
    finally:
        session.close()


def test_wait_emulator_rejects_wrong_avd(monkeypatch, tmp_path):
    automation = _patch_devices(monkeypatch, [_FakeDevice("emulator-5556")])
    monkeypatch.setattr(automation, "emulator_avd_name", lambda adb: "other-avd")
    session = AutomationSession(adb_path="adb", analysis_dir=str(tmp_path))
    try:
        with pytest.raises(Exception) as exc:
            session.wait_emulator(
                timeout=10, serial="emulator-5556", avd="badger-api34"
            )
        assert "other-avd" in str(exc.value)
        assert "badger-api34" in str(exc.value)
    finally:
        session.close()


def test_wait_emulator_fails_when_started_process_exits(monkeypatch, tmp_path):
    automation = _patch_devices(monkeypatch, [])

    class DeadProc:
        def poll(self):
            return 2

    session = AutomationSession(adb_path="adb", analysis_dir=str(tmp_path))
    try:
        session._emulator_proc = DeadProc()
        session._emulator_serial = "emulator-5558"
        session._emulator_log_path = str(tmp_path / "emulator.log")
        with pytest.raises(Exception) as exc:
            session.wait_emulator(timeout=10, serial="emulator-5558")
        assert "code 2" in str(exc.value)
    finally:
        session.close()


from src.api_proxy import CertificateAuthority, subject_hash_old
from src.automation import (
    CA_PROXY_DIR,
    CA_STAGE_DIR,
    CA_SYSTEM_STORES,
    CA_UPLOAD_DIR,
    parse_certificate_file,
)


class _CertAdb:
    adb_path = sys.executable
    serial = "emulator-5554"

    def __init__(self, root=True):
        self.root = root
        self.commands = []
        self.upload_names = []
        self.proxy_names = []
        self.uploaded = {}
        self.mounted = set()

    def shell(self, command, timeout=None):
        self.commands.append(command)
        if command == "id -u":
            return "0" if self.root else "2000"
        if command.startswith("mount --bind "):
            parts = command.split()
            if len(parts) >= 4:
                self.mounted.add(parts[-1])
            return ""
        if command.startswith("umount "):
            self.mounted.discard(command.split()[-1])
            return ""
        if command.startswith("cat /proc/self/mountinfo"):
            return "\n".join(
                f"1 1 0:1 / {store} rw - none {CA_STAGE_DIR} rw"
                for store in sorted(self.mounted)
            )
        if command.startswith("ls "):
            if CA_UPLOAD_DIR in command:
                return "\n".join(self.upload_names)
            if CA_PROXY_DIR in command:
                return "\n".join(self.proxy_names)
            names = self.upload_names + self.proxy_names
            if command.startswith("ls -1 "):
                return "\n".join(names)
            for name in names:
                if command.rstrip().endswith(name) or f"/{name} " in command:
                    return name + "\n"
            return ""
        return ""

    def run(self, *args, timeout=None):
        if args and args[0] == "root":
            if self.root:
                return "adbd is already running as root"
            raise AdbError("adbd cannot run as root in production builds")
        return ""

    def push(self, local, remote, timeout=300):
        with open(local, "rb") as handle:
            data = handle.read()
        self.uploaded[remote] = data
        name = os.path.basename(remote)
        target = self.upload_names if remote.startswith(CA_UPLOAD_DIR) else self.proxy_names
        if name not in target:
            target.append(name)
        return ""


def _write_ca(ca, path):
    with open(ca.cert_path, "rb") as source, open(path, "wb") as target:
        target.write(source.read())


def test_parse_certificate_pem_der_and_bundle(tmp_path):
    first = CertificateAuthority(str(tmp_path / "ca-one"))
    second = CertificateAuthority(str(tmp_path / "ca-two"))
    with open(first.cert_path, "rb") as handle:
        pem_one = handle.read()
    with open(second.cert_path, "rb") as handle:
        pem_two = handle.read()
    with open(first.der_path, "rb") as handle:
        der_one = handle.read()

    assert parse_certificate_file(pem_one) == [der_one]
    assert parse_certificate_file(der_one) == [der_one]
    assert parse_certificate_file(pem_one + b"\n" + pem_two) == [
        der_one,
        parse_certificate_file(pem_two)[0],
    ]
    assert parse_certificate_file(pem_one + pem_one) == [der_one]
    with pytest.raises(AutomationError, match="证书解析失败"):
        parse_certificate_file(b"not a certificate")


def test_install_certificate_bind_mounts_system_and_apex(tmp_path):
    ca = CertificateAuthority(str(tmp_path / "ca"))
    cert_path = tmp_path / "burp.pem"
    _write_ca(ca, cert_path)
    with open(ca.der_path, "rb") as handle:
        der = handle.read()
    adb = _CertAdb(root=True)
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path / "analysis"))
    session._ensure_device = lambda: adb
    try:
        result = session.install_ca_certificate(str(cert_path))
    finally:
        session.close()

    expected_name = subject_hash_old(der) + ".0"
    assert result["installed"] is True
    assert result["trusted"] is True
    assert result["store_kind"] == "system"
    assert result["count"] == 1
    assert "/system/etc/security/cacerts" in result["store"]
    assert "/apex/com.android.conscrypt/cacerts" in result["store"]
    assert adb.upload_names == [expected_name]
    assert any(
        command.startswith(f"cp {CA_SYSTEM_STORES[1]}/*.0 {CA_STAGE_DIR}/")
        for command in adb.commands
    )
    for store in CA_SYSTEM_STORES:
        assert f"mount --bind {CA_STAGE_DIR} {store}" in adb.commands


def test_install_certificate_falls_back_to_user_store_without_root(tmp_path):
    ca = CertificateAuthority(str(tmp_path / "ca"))
    cert_path = tmp_path / "yakit.cer"
    _write_ca(ca, cert_path)
    adb = _CertAdb(root=False)
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path / "analysis"))
    session._ensure_device = lambda: adb
    try:
        result = session.install_ca_certificate(str(cert_path))
    finally:
        session.close()

    assert result["installed"] is True
    assert result["trusted"] is False
    assert result["store_kind"] == "user"
    assert result["store"] == "user"
    assert any(command.startswith("su -c ") for command in adb.commands)
    assert "targetSdk>=24" in result["detail"]


def test_rebuild_ca_store_keeps_uploaded_and_proxy_certificates(tmp_path):
    adb = _CertAdb(root=True)
    adb.upload_names = ["aaaaaaaa.0"]
    adb.proxy_names = ["bbbbbbbb.0"]
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path / "analysis"))
    try:
        combined = session._rebuild_ca_store(adb, include_proxy=True)
        assert combined["active"] is True
        assert any(
            command.startswith(f"cp {CA_UPLOAD_DIR}/*.0") for command in adb.commands
        )
        assert any(
            command.startswith(f"cp {CA_PROXY_DIR}/*.0") for command in adb.commands
        )

        adb.commands.clear()
        kept = session._rebuild_ca_store(adb, include_proxy=False)
        assert kept["active"] is True
        assert any(
            command.startswith(f"cp {CA_UPLOAD_DIR}/*.0") for command in adb.commands
        )
        assert not any(
            command.startswith(f"cp {CA_PROXY_DIR}/*.0") for command in adb.commands
        )
    finally:
        session.close()


def test_proxy_ca_info_and_export(tmp_path):
    session = AutomationSession(
        adb_path=sys.executable, analysis_dir=str(tmp_path / "analysis")
    )
    try:
        info = session.proxy_ca_info()
        assert os.path.isfile(info["cert"])
        assert os.path.isfile(info["der"])
        assert info["hash"]
        assert info["fingerprint"]

        pem = session.proxy_export_ca(str(tmp_path / "exported.pem"))
        assert pem["format"] == "pem"
        assert os.path.isfile(pem["path"])

        der = session.proxy_export_ca(str(tmp_path / "exported"))
        assert der["format"] == "der"
        assert der["path"].endswith(".cer")
        assert os.path.isfile(der["path"])
    finally:
        session.close()
