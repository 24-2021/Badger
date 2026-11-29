import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.adb import (
    Adb,
    AdbError,
    Device,
    PackageInfo,
    logcat_allowed,
    parse_devices,
    parse_foreground_package,
    parse_logcat_line,
    parse_package_dump,
    parse_package_times,
    parse_pm_packages,
    parse_ps_frida,
    resolve_adb_path,
    valid_package,
)


def test_parse_devices_filters_header_and_reads_attrs():
    output = """List of devices attached
emulator-5554\tdevice product:sdk_gphone64 model:Pixel_6 device:emu64 transport_id:1
R58M123456A\tunauthorized usb:1-1 transport_id:2
0123456789ABCDEF\toffline transport_id:3
"""
    devices = parse_devices(output)
    assert len(devices) == 3
    assert devices[0].serial == "emulator-5554"
    assert devices[0].online
    assert devices[0].model == "Pixel_6"
    assert devices[1].state == "unauthorized"
    assert not devices[1].online
    assert devices[2].online is False


def test_parse_pm_packages_handles_paths_and_version_code():
    output = """
package:/data/app/~~x/base.apk=com.example.alpha versionCode:42
package:com.example.beta versionCode:7
package:/data/app/x/split_config.arm64.apk=com.example.alpha
garbage
"""
    packages = parse_pm_packages(output, system=False)
    assert [item.package for item in packages] == ["com.example.alpha", "com.example.beta"]
    alpha = packages[0]
    assert alpha.version_code == 42
    assert alpha.apk_path.endswith("base.apk")
    assert alpha.system is False
    assert PackageInfo(package="x").display == "x"


def test_parse_package_dump_and_foreground():
    dump = """
    versionCode=123 versionName=1.2.3
    codePath=/data/app/~~abc/com.example.app-xyz/base.apk
    userId=10123
    firstInstallTime=2024-01-01 10:00:00
    lastUpdateTime=2024-02-02 11:00:00
    flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]
    """
    details = parse_package_dump(dump)
    assert details.version_code == 123
    assert details.version_name == "1.2.3"
    assert details.user_id == "10123"
    assert "HAS_CODE" in details.flags
    assert details.last_update.startswith("2024-02-02")

    activity = """
    mResumedActivity: ActivityRecord{123 u0 com.example.app/.MainActivity t42}
    topResumedActivity=ActivityRecord{456 u10 com.other.app/.Launcher}
    """
    assert parse_foreground_package(activity) == "com.example.app"


def test_list_packages_merges_install_times_and_system_flag(monkeypatch):
    adb = Adb("adb", "serial")

    def fake_run(_self, *args, timeout=None):
        command = " ".join(str(arg) for arg in args)
        if command == "shell pm list packages -f --show-versioncode":
            return (
                "package:/system/app/SystemUI/SystemUI.apk=com.android.systemui versionCode:35\n"
                "package:/data/app/com.demo-1/base.apk=com.demo versionCode:12\n"
            )
        if command == "shell pm list packages -f -3 --show-versioncode":
            return "package:/data/app/com.demo-1/base.apk=com.demo versionCode:12\n"
        if command == "shell dumpsys package":
            return (
                "Package [com.android.systemui] (a):\n"
                "  firstInstallTime=2022-01-01 09:00:00\n"
                "  lastUpdateTime=2024-01-01 09:00:00\n"
                "Package [com.demo] (b):\n"
                "  firstInstallTime=2023-05-01 10:00:00\n"
                "  lastUpdateTime=2024-05-01 11:00:00\n"
            )
        raise AdbError(command)

    monkeypatch.setattr(Adb, "run", fake_run)
    packages = {item.package: item for item in adb.list_packages(include_system=True)}
    assert packages["com.demo"].system is False
    assert packages["com.android.systemui"].system is True
    assert packages["com.demo"].install_time == "2023-05-01 10:00:00"
    assert packages["com.demo"].last_update == "2024-05-01 11:00:00"


def test_parse_package_times_groups_by_package():
    output = """
Packages:
  Package [com.example.alpha] (abc):
    userId=10123
    firstInstallTime=2024-01-01 10:00:00
    lastUpdateTime=2024-02-02 11:00:00
  Package [com.example.beta] (def):
    userId=10124
  Package [com.example.alpha] (duplicate):
    firstInstallTime=2030-01-01 00:00:00
"""
    times = parse_package_times(output)
    assert times["com.example.alpha"] == {
        "install_time": "2024-01-01 10:00:00",
        "last_update": "2024-02-02 11:00:00",
    }
    assert times["com.example.beta"]["install_time"] == ""
    assert times["com.example.alpha"]["install_time"] == "2024-01-01 10:00:00"


def test_logcat_parse_and_filters():
    line = "11-24 12:34:56.789  1234  5678 I MyTag   : hello world"
    entry = parse_logcat_line(line)
    assert entry is not None
    assert entry["pid"] == "1234"
    assert entry["level"] == "I"
    assert entry["tag"] == "MyTag"
    assert entry["msg"] == "hello world"
    assert parse_logcat_line("--------- beginning of main") is None
    assert logcat_allowed(entry, "I", "MyTag", "hello")
    assert not logcat_allowed(entry, "W", "", "")
    assert not logcat_allowed(entry, "V", "Other", "")
    assert not logcat_allowed(entry, "V", "", "absent")


def test_package_validation_and_frida_ps():
    assert valid_package("com.example.app")
    assert valid_package("com.example.app.debug")
    assert not valid_package("not a package")
    assert not valid_package("com..bad")
    assert not valid_package("")
    ps = "u0_a123 12345 1 123456 12345 ffffffff S frida-server"
    assert parse_ps_frida(ps) == "12345"
    assert parse_ps_frida("u0_a1 1 1 0 0 S android") is None


def test_adb_base_and_missing_binary(monkeypatch):
    monkeypatch.setattr("src.adb.find_adb", lambda explicit="": "")
    adb = Adb("definitely-not-a-real-adb-binary")
    assert not adb.available
    try:
        adb.devices()
    except AdbError as exc:
        assert "adb" in str(exc).lower() or "not" in str(exc).lower()
    else:
        raise AssertionError("expected AdbError for missing adb")


def test_start_app_falls_back_when_monkey_returns_error(monkeypatch):
    adb = Adb(sys.executable)
    calls = []

    def fake_shell(command, timeout=None):
        calls.append(command)
        if command.startswith("monkey"):
            raise AdbError(
                "adb shell monkey ... 失败: ** No activities found to run, monkey aborted."
            )
        if command.startswith("cmd package resolve-activity"):
            return "priority=0 preferredOrder=0\ncom.discord/.main.MainDefault"
        if command.startswith("am start"):
            return "Starting: Intent { cmp=com.discord/.main.MainDefault }"
        raise AssertionError(command)

    monkeypatch.setattr(adb, "shell", fake_shell)
    output = adb.start_app("com.discord")
    assert output.startswith("Starting:")
    assert any(
        command.startswith("am start -n 'com.discord/.main.MainDefault'")
        for command in calls
    )


def test_start_app_falls_back_when_monkey_binary_is_missing(monkeypatch):
    adb = Adb(sys.executable)
    calls = []

    def fake_shell(command, timeout=None):
        calls.append(command)
        if command.startswith("monkey"):
            raise AdbError(
                "adb shell monkey ... 失败: /system/bin/sh: monkey: inaccessible or not found"
            )
        if command.startswith("cmd package resolve-activity"):
            return "priority=0 preferredOrder=0\ncom.discord/.main.MainDefault"
        if command.startswith("am start"):
            return "Starting: Intent { cmp=com.discord/.main.MainDefault }"
        raise AssertionError(command)

    monkeypatch.setattr(adb, "shell", fake_shell)
    output = adb.start_app("com.discord")
    assert output.startswith("Starting:")
    assert any(
        command.startswith("am start -n 'com.discord/.main.MainDefault'")
        for command in calls
    )


def test_start_app_reports_package_without_launcher_activity(monkeypatch):
    adb = Adb(sys.executable)

    def fake_shell(command, timeout=None):
        if command.startswith("monkey"):
            raise AdbError("** No activities found to run, monkey aborted.")
        if command.startswith("cmd package resolve-activity"):
            return "No activity found"
        if command.startswith("pm resolve-activity"):
            return "No activity found"
        raise AssertionError(command)

    monkeypatch.setattr(adb, "shell", fake_shell)
    with pytest.raises(AdbError, match="没有可启动的 Activity"):
        adb.start_app("cn.oneplus.wallet")


def test_resolve_adb_path_uses_project_relative_path():
    resolved = resolve_adb_path("platform-tools/adb.exe")
    assert os.path.isabs(resolved)
    assert resolved.endswith(os.path.join("platform-tools", "adb.exe"))


def test_resolve_adb_path_keeps_bare_command_for_path_lookup():
    assert resolve_adb_path("adb") == "adb"
