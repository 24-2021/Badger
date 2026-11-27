import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import adb

POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes only")


def _script(path, executable=True):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    mode = 0o755 if executable else 0o644
    os.chmod(path, mode)
    return str(path)


def _isolate(monkeypatch, tmp_path, windows, which=""):
    monkeypatch.setattr(adb, "project_dir", lambda: str(tmp_path / "project"))
    monkeypatch.setattr(adb, "_is_windows", lambda: windows)
    monkeypatch.setattr(adb.shutil, "which", lambda name: which or None)
    monkeypatch.setattr(adb.os.path, "expanduser", lambda value: str(tmp_path / "home"))
    for env in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        monkeypatch.delenv(env, raising=False)


@POSIX_ONLY
def test_bundled_windows_exe_is_ignored_off_windows(tmp_path, monkeypatch):
    _script(tmp_path / "project" / "platform-tools" / "adb.exe", executable=False)
    path_adb = _script(tmp_path / "bin" / "adb")
    _isolate(monkeypatch, tmp_path, windows=False, which=path_adb)
    assert adb.find_adb("") == os.path.abspath(path_adb)


@POSIX_ONLY
def test_even_an_executable_exe_is_never_chosen_off_windows(tmp_path, monkeypatch):
    exe = _script(tmp_path / "project" / "platform-tools" / "adb.exe", executable=True)
    _isolate(monkeypatch, tmp_path, windows=False)
    # The fixed system fallbacks (e.g. /opt/homebrew/bin/adb) may exist on the
    # machine running the tests, so only assert the bundled .exe is never used.
    chosen = adb.find_adb("")
    assert chosen != os.path.abspath(exe)
    assert not chosen.lower().endswith(".exe")


@POSIX_ONLY
def test_non_executable_adb_is_skipped(tmp_path, monkeypatch):
    _script(tmp_path / "project" / "platform-tools" / "adb", executable=False)
    path_adb = _script(tmp_path / "bin" / "adb")
    _isolate(monkeypatch, tmp_path, windows=False, which=path_adb)
    assert adb.find_adb("") == os.path.abspath(path_adb)


@POSIX_ONLY
def test_bundled_native_adb_still_wins_when_executable(tmp_path, monkeypatch):
    bundled = _script(tmp_path / "project" / "platform-tools" / "adb", executable=True)
    path_adb = _script(tmp_path / "bin" / "adb")
    _isolate(monkeypatch, tmp_path, windows=False, which=path_adb)
    assert adb.find_adb("") == os.path.abspath(bundled)


def test_windows_still_uses_the_bundled_exe(tmp_path, monkeypatch):
    exe = tmp_path / "project" / "platform-tools" / "adb.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ")
    _isolate(monkeypatch, tmp_path, windows=True)
    assert adb.find_adb("") == os.path.abspath(str(exe))
