import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.adb import Adb


def _adb(resolve_output):
    """An Adb whose monkey is missing and whose resolver returns ``resolve_output``."""
    adb = Adb.__new__(Adb)
    adb.adb_path = "adb"
    adb.serial = ""
    adb.timeout = 30
    adb.commands = []

    def fake_shell(command, timeout=None):
        adb.commands.append(command)
        if command.startswith("monkey"):
            return "/system/bin/sh: monkey: not found"
        if "resolve-activity" in command:
            return resolve_output
        return "Starting: Intent"

    adb.shell = fake_shell
    return adb


def test_inner_class_activity_is_quoted_for_the_device_shell():
    adb = _adb("priority=0 preferredOrder=0\ncom.example.app/com.example.app.Main$Inner")
    adb.start_app("com.example.app")
    assert adb.commands[-1] == "am start -n 'com.example.app/com.example.app.Main$Inner'"


def test_activity_of_a_different_package_with_same_prefix_is_ignored():
    adb = _adb("com.example.application/.Other")
    assert adb._resolve_activity("com.example.app") == ""


def test_activity_with_shell_metacharacters_is_rejected():
    for bad in (
        "com.example.app/.Main; rm -rf /sdcard",
        "com.example.app/.Main`id`",
        "com.example.app/.Main' && id '",
        "com.example.app/.Main | cat",
    ):
        assert _adb(bad)._resolve_activity("com.example.app") == "", bad


def test_normal_activity_forms_are_accepted():
    assert _adb("com.example.app/.MainActivity")._resolve_activity("com.example.app") == "com.example.app/.MainActivity"
    assert (
        _adb("com.example.app/com.example.app.ui.Splash")._resolve_activity("com.example.app")
        == "com.example.app/com.example.app.ui.Splash"
    )
