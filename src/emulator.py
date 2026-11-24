"""Android emulator discovery and lifecycle helpers for app-kai.

The repository can host a project-local Android SDK under ``android-sdk/`` and
AVDs under ``android-avd/``; ``scripts/setup_android.py`` downloads and creates
them.  System SDK installations and third-party emulators are still supported.
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import time
from typing import Callable, Dict, List, Optional

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


class EmulatorError(RuntimeError):
    """Raised when an emulator binary/AVD cannot be used."""


def _project_dir() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def project_sdk_root() -> str:
    return os.path.join(_project_dir(), "android-sdk")


def project_avd_home() -> str:
    return os.path.join(_project_dir(), "android-avd")


def configure_project_android_env() -> Dict[str, str]:
    """Expose a project-local SDK/AVD to child adb/emulator processes.

    Existing user environment variables win, so a custom SDK is never
    silently replaced.
    """
    sdk = project_sdk_root()
    avd = project_avd_home()
    applied: Dict[str, str] = {}
    sdk_ready = os.path.isdir(os.path.join(sdk, "emulator")) or os.path.isdir(
        os.path.join(sdk, "platform-tools")
    )
    if sdk_ready:
        for name in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
            if not os.environ.get(name):
                os.environ[name] = sdk
                applied[name] = sdk
    if os.path.isdir(avd) and not os.environ.get("ANDROID_AVD_HOME"):
        os.environ["ANDROID_AVD_HOME"] = avd
        applied["ANDROID_AVD_HOME"] = avd
    return applied


def _port_is_free(port: int) -> bool:
    """Best-effort check for an emulator console/adb port pair."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def choose_emulator_port(start: int = 5554, end: int = 5682) -> int:
    """Pick a free even emulator port so its serial is known in advance."""
    if start < 5554 or end > 5682 or start > end or start % 2:
        raise EmulatorError("emulator 端口范围必须是 5554..5682 的偶数")
    for port in range(start, end + 1, 2):
        if _port_is_free(port) and _port_is_free(port + 1):
            return port
    raise EmulatorError("5554..5682 范围内没有空闲的 emulator 端口")


def log_tail(path: str, lines: int = 20, max_bytes: int = 32768) -> str:
    """Return the last few lines of an emulator log without loading it whole."""
    if not path:
        return ""
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - max_bytes))
            data = handle.read()
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace").strip()
    return "\n".join(text.splitlines()[-lines:])


def emulator_avd_name(adb) -> str:
    """Ask a running emulator which AVD it is; empty when unavailable."""
    output = adb.run("emu", "avd", "name", timeout=10)
    for line in output.splitlines():
        value = line.strip()
        if not value or value.upper() == "OK":
            continue
        if value.startswith(("ERROR", "KO:", "unknown command")):
            continue
        return value
    return ""


def _candidate_paths(explicit: str = "") -> List[str]:
    configure_project_android_env()
    candidates: List[str] = []
    if explicit:
        candidates.append(explicit)
    for env_name in ("ANDROID_SDK_ROOT", "ANDROID_HOME", "ANDROID_EMULATOR"):
        root = os.environ.get(env_name, "")
        if not root:
            continue
        if os.path.basename(root).lower().startswith("emulator"):
            candidates.append(root)
        else:
            candidates.append(os.path.join(root, "emulator", "emulator.exe"))
            candidates.append(os.path.join(root, "emulator", "emulator"))
    project = _project_dir()
    candidates.extend(
        [
            os.path.join(project, "android-sdk", "emulator", "emulator.exe"),
            os.path.join(project, "android-sdk", "emulator", "emulator"),
            os.path.join(project, "emulator", "emulator.exe"),
            os.path.join(project, "emulator", "emulator"),
            os.path.join(project, "platform-tools", "emulator.exe"),
        ]
    )
    home = os.path.expanduser("~")
    local = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
    candidates.extend(
        [
            os.path.join(local, "Android", "Sdk", "emulator", "emulator.exe"),
            os.path.join(home, "AppData", "Local", "Android", "Sdk", "emulator", "emulator.exe"),
            os.path.join(home, "Library", "Android", "sdk", "emulator", "emulator"),
            os.path.join(home, "Android", "Sdk", "emulator", "emulator"),
            "/usr/local/bin/emulator",
            "/usr/bin/emulator",
        ]
    )
    return candidates


def find_emulator(explicit: str = "") -> str:
    """Return an existing emulator executable or an empty string."""
    for candidate in _candidate_paths(explicit):
        if candidate and os.path.isfile(candidate):
            return os.path.abspath(candidate)
    found = shutil.which("emulator")
    return os.path.abspath(found) if found else ""


def _run_emulator(executable: str, args: List[str], timeout: int = 30) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            [executable] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired as exc:
        raise EmulatorError("emulator 命令超时") from exc
    except OSError as exc:
        raise EmulatorError(f"无法执行 emulator: {exc}") from exc


def list_avds(emulator_path: str = "") -> List[str]:
    """List AVD names known to the selected emulator."""
    executable = find_emulator(emulator_path)
    if not executable:
        raise EmulatorError(
            "未找到 Android emulator。请运行 install_android.bat / install_android.sh，"
            "或填写 emulator.exe 的完整路径。"
        )
    result = _run_emulator(executable, ["-list-avds"], timeout=20)
    text = result.stdout.decode("utf-8", errors="replace") if isinstance(result.stdout, bytes) else str(result.stdout)
    names: List[str] = []
    for line in text.splitlines():
        name = line.strip()
        if not name or name.startswith(("INFO", "WARNING", "ERROR", "PANIC")):
            continue
        if name not in names:
            names.append(name)
    return names


def validate_avd_name(name: str) -> str:
    name = (name or "").strip()
    if not name or not re.match(r"^[A-Za-z0-9_.-]+$", name):
        raise EmulatorError("AVD 名称不合法")
    return name


def start_avd(
    avd: str,
    emulator_path: str = "",
    no_window: bool = False,
    wipe_data: bool = False,
    port: int = 0,
    log_path: str = "",
) -> Dict[str, object]:
    """Start an AVD without waiting for boot. Returns process metadata."""
    executable = find_emulator(emulator_path)
    if not executable:
        raise EmulatorError(
            "未找到 Android emulator。请运行 install_android.bat / install_android.sh，"
            "或填写 emulator.exe 的完整路径。"
        )
    name = validate_avd_name(avd)
    if port:
        if not 5554 <= int(port) <= 5682 or int(port) % 2:
            raise EmulatorError("emulator 端口必须是 5554 到 5682 之间的偶数")
        actual_port = int(port)
    else:
        actual_port = choose_emulator_port()
    args = [
        executable,
        "-avd",
        name,
        "-no-boot-anim",
        "-no-audio",
        "-port",
        str(actual_port),
    ]
    if no_window:
        args.extend(["-no-window", "-gpu", "swiftshader_indirect"])
    if wipe_data:
        args.append("-wipe-data")
    output = subprocess.DEVNULL
    log_handle = None
    if log_path:
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
        log_handle = open(log_path, "ab")
        output = log_handle
    try:
        proc = subprocess.Popen(
            args,
            stdout=output,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
        )
    except OSError as exc:
        if log_handle is not None:
            log_handle.close()
        raise EmulatorError(f"启动 emulator 失败: {exc}") from exc
    if log_handle is not None:
        log_handle.close()
    return {
        "process": proc,
        "avd": name,
        "serial": f"emulator-{actual_port}",
        "port": actual_port,
        "booted": False,
        "command": " ".join(args),
        "log_path": log_path,
    }


def external_emulator_addresses() -> List[Dict[str, str]]:
    """Common ADB addresses used by Windows Android emulators."""
    return [
        {"name": "Android Studio Emulator", "address": "emulator-5554", "kind": "avd"},
        {"name": "MuMu Player", "address": "127.0.0.1:7555", "kind": "tcp"},
        {"name": "LDPlayer", "address": "127.0.0.1:5555", "kind": "tcp"},
        {"name": "NoxPlayer", "address": "127.0.0.1:62001", "kind": "tcp"},
        {"name": "BlueStacks", "address": "127.0.0.1:5555", "kind": "tcp"},
    ]


def wait_for_boot(
    adb,
    timeout: int = 180,
    cancel: Optional[object] = None,
    log: Callable[[str], None] = lambda message: None,
    process: Optional[object] = None,
    log_path: str = "",
) -> Dict[str, str]:
    """Poll the selected device until sys.boot_completed=1.

    `adb` is an Adb instance already bound to a serial.  Raises EmulatorError
    on timeout, cancellation, or an emulator process that exited early.
    """
    deadline = time.time() + max(10, int(timeout))
    last_error = ""
    while time.time() < deadline:
        if cancel is not None and getattr(cancel, "is_set", lambda: False)():
            raise EmulatorError("等待模拟器启动已取消")
        poll = getattr(process, "poll", None) if process is not None else None
        if callable(poll):
            code = poll()
            if code is not None:
                tail = log_tail(log_path) if log_path else ""
                detail = f"\n{tail}" if tail else ""
                raise EmulatorError(f"emulator 进程已退出 (code {code}){detail}")
        try:
            if adb.getprop("sys.boot_completed").strip() == "1":
                info = adb.device_summary()
                info["serial"] = adb.serial
                info["booted"] = True
                log(f"模拟器已启动: {adb.serial}")
                return info
        except Exception as exc:
            last_error = str(exc)
        time.sleep(2)
    suffix = f"（最后错误: {last_error}）" if last_error else ""
    raise EmulatorError(f"等待模拟器启动超时 {timeout}s{suffix}")


def install_apk(adb, apk_path: str, reinstall: bool = True, timeout: int = 300) -> str:
    """Install a local APK/APKS through adb."""
    path = os.path.abspath(os.path.expanduser(apk_path))
    if not os.path.isfile(path):
        raise EmulatorError(f"APK 不存在: {path}")
    args = ["install"]
    if reinstall:
        args.append("-r")
    if path.lower().endswith(".apks"):
        args.append("--multiple")
    args.append(path)
    output = adb.run(*args, timeout=timeout)
    if "Success" not in output and "success" not in output:
        raise EmulatorError(output.strip() or "adb install 未返回 Success")
    return output.strip()


def stop_emulator(adb, serial: str = "") -> str:
    """Ask an emulator to shut down through adb console."""
    if not serial.startswith("emulator-"):
        raise EmulatorError("只能停止 serial 以 emulator- 开头的本地 AVD")
    output = adb.run("emu", "kill", timeout=20).strip()
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            if not any(device.serial == serial for device in adb.devices()):
                break
        except Exception:
            break
        time.sleep(0.5)
    return output


def boot_property(adb) -> Dict[str, str]:
    """Small helper used by tests and status output."""
    return {
        "boot_completed": adb.getprop("sys.boot_completed").strip(),
        "qemu": adb.getprop("ro.kernel.qemu").strip(),
    }
