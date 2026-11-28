"""Filesystem locations for source checkouts and frozen Windows builds.

Source runs keep everything under the repository root.  A PyInstaller build
puts read-only assets in ``sys._MEIPASS`` while configuration, hooks, analysis
output and downloaded tools must live next to ``Badger.exe``.  All modules use
this file so both layouts resolve the same directories.
"""
from __future__ import annotations

import os
import shutil
import sys
from typing import Iterable

_SOURCE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


PROJECT_ROOT = _SOURCE_ROOT


def _frozen_app_dir() -> str:
    """Writable data directory for a frozen build.

    Windows keeps data next to ``Badger.exe``.  A macOS ``.app`` bundle must not
    be written to (it breaks code signing and often lives in a read-only
    ``/Applications``), so user data goes to ``~/Library/Application Support``.
    """
    if sys.platform == "darwin":
        path = os.path.join(os.path.expanduser("~"), "Library", "Application Support", "Badger")
        os.makedirs(path, exist_ok=True)
        return path
    return os.path.dirname(os.path.abspath(sys.executable))


APP_DIR = _frozen_app_dir() if is_frozen() else PROJECT_ROOT
RESOURCE_DIR = str(getattr(sys, "_MEIPASS", APP_DIR if is_frozen() else PROJECT_ROOT))


def android_setup_hint() -> str:
    """How to install the Android SDK/emulator in this build.

    A frozen build ships no ``install_android.*`` scripts, so pointing users at
    them (as the Windows exe did) is a dead end on every platform.
    """
    if is_frozen():
        return "点 GUI 的「安装本地 AVD」，或运行 Badger --setup-android"
    return "运行 install_android.bat / install_android.sh"


def app_path(*parts: str) -> str:
    return os.path.join(APP_DIR, *parts)


def resource_path(*parts: str) -> str:
    return os.path.join(RESOURCE_DIR, *parts)


REPORT_EXTENSIONS = (".md", ".markdown", ".txt")
HAR_EXTENSIONS = (".har", ".json")


def resolve_output_path(path: str, extensions: Iterable[str]) -> str:
    """Validate a caller-chosen output file and return its absolute path.

    Output paths are intentionally not confined to the analysis folder (users
    export to their desktop), but they must be a plain file with an expected
    extension and a destination that is not itself a symlink.  That keeps a
    tool call from overwriting shell start-up files, ``authorized_keys``, a
    FIFO, or the target of a symlink planted at the chosen name.
    """
    text = str(path or "").strip()
    if not text:
        raise ValueError("输出路径不能为空")
    target = os.path.abspath(os.path.expanduser(text))
    allowed = tuple(ext.lower() for ext in extensions)
    if os.path.splitext(target)[1].lower() not in allowed:
        raise ValueError(f"输出文件扩展名必须是 {' / '.join(allowed)}: {os.path.basename(target)}")
    if os.path.isdir(target):
        raise ValueError(f"输出路径是目录，不是文件: {target}")
    if os.path.islink(target):
        raise ValueError(f"拒绝写入符号链接: {target}")
    if os.path.exists(target) and not os.path.isfile(target):
        raise ValueError(f"输出路径不是普通文件: {target}")
    return target


def _copy_missing(source: str, target: str) -> None:
    if not os.path.isfile(source):
        return
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if not os.path.exists(target):
        shutil.copy2(source, target)


def ensure_runtime_assets(extra_files: Iterable[str] = ()) -> None:
    """Seed editable assets next to the exe without overwriting user edits.

    The frozen build keeps built-in hooks and adb inside the archive.  Users
    must still be able to add or edit hooks and point at a local adb, so only
    missing files are copied on startup.  Frida server archives stay in the
    read-only resource directory and are read from there directly.
    """
    if not is_frozen():
        return

    hook_source = resource_path("hook_scripts")
    hook_target = app_path("hook_scripts")
    os.makedirs(hook_target, exist_ok=True)
    if os.path.isdir(hook_source):
        for name in os.listdir(hook_source):
            if name.endswith(".js"):
                _copy_missing(
                    os.path.join(hook_source, name),
                    os.path.join(hook_target, name),
                )

    for relative in (
        "platform-tools/adb.exe",
        "platform-tools/AdbWinApi.dll",
        "platform-tools/AdbWinUsbApi.dll",
        "platform-tools/NOTICE.txt",
        *extra_files,
    ):
        _copy_missing(resource_path(relative), app_path(relative))
