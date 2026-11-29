"""ADB helpers for Badger.

All parsing lives in module-level functions so it can be tested without a
device.  `Adb` only adds process execution on top of those functions.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .app_paths import APP_DIR

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_PACKAGE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$")
_LEVELS = {"V": 2, "D": 3, "I": 4, "W": 5, "E": 6, "F": 7, "S": 8}


class AdbError(RuntimeError):
    """Raised when adb is missing or a command fails."""


@dataclass
class Device:
    serial: str
    state: str
    model: str = ""
    product: str = ""
    device: str = ""
    transport_id: str = ""

    @property
    def online(self) -> bool:
        return self.state == "device"

    @property
    def label(self) -> str:
        bits = [self.serial]
        if self.model:
            bits.append(self.model.replace("_", " "))
        if self.state != "device":
            bits.append(f"[{self.state}]")
        return "  ·  ".join(bits)


@dataclass
class PackageInfo:
    package: str
    apk_path: str = ""
    version_code: Optional[int] = None
    version_name: str = ""
    system: bool = False
    pid: Optional[int] = None
    install_time: str = ""
    last_update: str = ""

    @property
    def display(self) -> str:
        suffix = f"  v{self.version_name}" if self.version_name else ""
        return f"{self.package}{suffix}"


@dataclass
class PackageDetails:
    package: str
    version_name: str = ""
    version_code: Optional[int] = None
    code_path: str = ""
    user_id: str = ""
    first_install: str = ""
    last_update: str = ""
    flags: List[str] = field(default_factory=list)


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def project_dir() -> str:
    """Return the application directory (repository or exe folder)."""
    return APP_DIR


def resolve_adb_path(value: str) -> str:
    """Resolve a configured adb path against the project directory.

    Relative paths in ``gui_config.json`` are intentionally project
    relative, so moving the checkout does not invalidate the config.  A
    bare command name such as ``adb`` is left alone for PATH lookup.
    """
    value = (value or "").strip().strip('"').strip("'")
    if not value:
        return ""
    value = os.path.expandvars(os.path.expanduser(value))
    if os.path.isabs(value):
        return os.path.normpath(value)
    has_separator = os.sep in value or (os.altsep is not None and os.altsep in value)
    project_candidate = os.path.join(project_dir(), value)
    if has_separator or os.path.isfile(project_candidate):
        return os.path.normpath(os.path.abspath(project_candidate))
    return value


def _is_windows() -> bool:
    return os.name == "nt"


def _adb_names() -> Tuple[str, ...]:
    return ("adb.exe", "adb") if _is_windows() else ("adb",)


def _usable_adb(path: str) -> bool:
    """A real adb for this OS: never a Windows .exe elsewhere, and executable."""
    if not path or not os.path.isfile(path):
        return False
    if _is_windows():
        return True
    if path.lower().endswith(".exe"):
        return False
    return os.access(path, os.X_OK)


def find_adb(explicit: str = "") -> str:
    """Return a usable adb path or an empty string.

    Search order: explicit setting, bundled platform-tools next to the
    project, PATH, ANDROID_SDK_ROOT/ANDROID_HOME, then the usual
    Windows/macOS/Linux install locations.
    """
    candidates: List[str] = []
    if explicit:
        candidates.append(resolve_adb_path(explicit))
    here = project_dir()
    for name in _adb_names():
        candidates.append(os.path.join(here, "platform-tools", name))
    which = shutil.which("adb")
    if which:
        candidates.append(which)
    for env_name in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        root = os.environ.get(env_name, "")
        if root:
            for name in _adb_names():
                candidates.append(os.path.join(root, "platform-tools", name))
    home = os.path.expanduser("~")
    candidates.extend(
        [
            os.path.join(home, "AppData", "Local", "Android", "Sdk", "platform-tools", "adb.exe"),
            os.path.join(home, "Library", "Android", "sdk", "platform-tools", "adb"),
            "/opt/homebrew/bin/adb",
            "/usr/local/bin/adb",
            "/usr/bin/adb",
            os.path.join(home, "Android", "Sdk", "platform-tools", "adb"),
        ]
    )
    for path in candidates:
        if _usable_adb(path):
            return os.path.abspath(path)
    return ""


def parse_devices(output: str) -> List[Device]:
    """Parse `adb devices -l`."""
    devices: List[Device] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        attrs: Dict[str, str] = {}
        for token in parts[2:]:
            if ":" in token:
                key, value = token.split(":", 1)
                attrs[key] = value
        devices.append(
            Device(
                serial=serial,
                state=state,
                model=attrs.get("model", ""),
                product=attrs.get("product", ""),
                device=attrs.get("device", ""),
                transport_id=attrs.get("transport_id", ""),
            )
        )
    return devices


def parse_pm_packages(output: str, system: bool = False) -> List[PackageInfo]:
    """Parse `pm list packages -f --show-versioncode` output.

    Handles all known line shapes:
        package:/data/app/x/base.apk=com.example versionCode:42
        package:com.example versionCode:42
        package:/data/app/x/base.apk=com.example
    """
    result: List[PackageInfo] = []
    seen = set()
    for raw in output.splitlines():
        line = raw.strip()
        if not line.startswith("package:"):
            continue
        body = line[len("package:") :]
        version_code: Optional[int] = None
        match = re.search(r"\s+versionCode:(\d+)\s*$", body)
        if match:
            version_code = int(match.group(1))
            body = body[: match.start()]
        apk_path = ""
        package = body
        if "=" in body:
            apk_path, package = body.rsplit("=", 1)
        package = package.strip()
        if not package or package in seen:
            continue
        seen.add(package)
        result.append(
            PackageInfo(
                package=package,
                apk_path=apk_path.strip(),
                version_code=version_code,
                system=system,
            )
        )
    result.sort(key=lambda item: item.package)
    return result


def parse_package_times(output: str) -> Dict[str, Dict[str, str]]:
    """Map package names to first-install / last-update timestamps.

    `dumpsys package` prints all packages in one call, avoiding one ADB round
    trip per app::

        Package [com.example] (abc):
          firstInstallTime=2024-01-01 10:00:00
          lastUpdateTime=2024-02-02 11:00:00
    """
    result: Dict[str, Dict[str, str]] = {}
    current = ""
    for raw in output.splitlines():
        line = raw.strip()
        header = re.match(r"Package \[([^\]]+)\]", line)
        if header:
            current = header.group(1).strip()
            result.setdefault(current, {"install_time": "", "last_update": ""})
            continue
        if not current:
            continue
        match = re.match(r"(firstInstallTime|lastUpdateTime)=(.+)", line)
        if not match:
            continue
        key = "install_time" if match.group(1) == "firstInstallTime" else "last_update"
        if not result[current][key]:
            result[current][key] = match.group(2).strip()
    return result


def parse_package_dump(output: str) -> PackageDetails:
    """Extract the useful fields from `dumpsys package <pkg>`."""
    details = PackageDetails(package="")
    patterns = {
        "version_name": r"versionName=([^\s]+)",
        "version_code": r"versionCode=(\d+)",
        "code_path": r"codePath=([^\s]+)",
        "user_id": r"userId=(\d+)",
        "first_install": r"firstInstallTime=([^\n]+)",
        "last_update": r"lastUpdateTime=([^\n]+)",
    }
    for field_name, pattern in patterns.items():
        match = re.search(pattern, output)
        if not match:
            continue
        value = match.group(1).strip()
        if field_name == "version_code":
            setattr(details, field_name, int(value))
        else:
            setattr(details, field_name, value)
    flags = re.search(r"flags=\[\s*([^\]]*)\]", output)
    if flags:
        details.flags = [part.strip() for part in flags.group(1).split() if part.strip()]
    return details


def parse_foreground_package(output: str) -> str:
    """Best-effort foreground package from `dumpsys activity activities`."""
    for pattern in (
        r"mResumedActivity:.*?\su\d+\s+([A-Za-z0-9_.]+)/",
        r"topResumedActivity=ActivityRecord\{.*?\su\d+\s+([A-Za-z0-9_.]+)/",
        r"mFocusedApp=.*?\su\d+\s+([A-Za-z0-9_.]+)/",
    ):
        match = re.search(pattern, output)
        if match:
            return match.group(1)
    return ""


def parse_logcat_line(line: str) -> Optional[Dict[str, str]]:
    """Parse a `logcat -v threadtime` line.

    Returns None for the separator line and for malformed output.
    """
    match = re.match(
        r"^(\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}\.\d+)\s+(\d+)\s+(\d+)\s+([VDIWEFS])\s+([^:]+):\s?(.*)$",
        line,
    )
    if not match:
        return None
    month_day, time_of_day, pid, tid, level, tag, message = match.groups()
    return {
        "date": month_day,
        "time": time_of_day,
        "pid": pid,
        "tid": tid,
        "level": level,
        "tag": tag.strip(),
        "msg": message,
    }


def logcat_allowed(entry: Dict[str, str], min_level: str, tag_filter: str, text_filter: str) -> bool:
    if _LEVELS.get(entry.get("level", "V"), 2) < _LEVELS.get(min_level, 2):
        return False
    if tag_filter and tag_filter.lower() not in entry.get("tag", "").lower():
        return False
    if text_filter and text_filter.lower() not in entry.get("msg", "").lower():
        return False
    return True


# ``package/.Activity`` or ``package/com.pkg.Activity$Inner`` -- nothing a shell could act on.
_ACTIVITY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*/[A-Za-z0-9_.$]+$")


def valid_package(name: str) -> bool:
    return bool(name and _PACKAGE_RE.match(name))


class Adb:
    """Thin synchronous wrapper around the adb binary."""

    def __init__(self, adb_path: str = "", serial: str = "", timeout: int = 30):
        self.adb_path = find_adb(adb_path)
        self.serial = serial
        self.timeout = timeout

    @property
    def available(self) -> bool:
        return bool(self.adb_path)

    def _base(self) -> List[str]:
        if not self.adb_path:
            raise AdbError(
                "未找到 adb。请安装 Android platform-tools，或在控制台填写 adb 可执行文件路径。"
            )
        command = [self.adb_path]
        if self.serial:
            command.extend(["-s", self.serial])
        return command

    def run(self, *args: str, timeout: Optional[int] = None) -> str:
        command = self._base() + [str(arg) for arg in args]
        try:
            proc = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout or self.timeout,
                creationflags=_CREATE_NO_WINDOW,
            )
        except subprocess.TimeoutExpired:
            raise AdbError(f"adb 命令超时: {' '.join(args)}")
        except FileNotFoundError:
            raise AdbError(f"adb 不存在: {self.adb_path}")
        output = _decode(proc.stdout or b"")
        if proc.returncode != 0:
            message = output.strip() or f"exit code {proc.returncode}"
            raise AdbError(f"adb {' '.join(args)} 失败: {message}")
        return output

    def shell(self, command: str, timeout: Optional[int] = None) -> str:
        return self.run("shell", command, timeout=timeout)

    def devices(self) -> List[Device]:
        return parse_devices(self.run("devices", "-l"))

    def getprop(self, name: str) -> str:
        try:
            return self.shell(f"getprop {name}", timeout=10).strip()
        except AdbError:
            return ""

    def device_summary(self) -> Dict[str, str]:
        return {
            "model": self.getprop("ro.product.model"),
            "android": self.getprop("ro.build.version.release"),
            "sdk": self.getprop("ro.build.version.sdk"),
            "abi": self.getprop("ro.product.cpu.abi"),
            "root": self.getprop("ro.build.tags"),
        }

    def pidof(self, package: str) -> Optional[int]:
        if not valid_package(package):
            return None
        try:
            output = self.shell(f"pidof {package}", timeout=10).strip()
        except AdbError:
            return None
        if not output:
            return None
        try:
            return int(output.split()[0])
        except (ValueError, IndexError):
            return None

    def _pm_packages(self, third_party_only: bool) -> List[PackageInfo]:
        flag = "-3 " if third_party_only else ""
        try:
            output = self.run("shell", f"pm list packages -f {flag}--show-versioncode", timeout=90)
        except AdbError:
            output = self.run("shell", f"pm list packages -f {flag}", timeout=90)
        return parse_pm_packages(output, system=False)

    def package_times(self) -> Dict[str, Dict[str, str]]:
        """Read install/update timestamps for every package in one ADB call."""
        try:
            output = self.run("shell", "dumpsys package", timeout=120)
        except AdbError:
            return {}
        return parse_package_times(output)

    def list_packages(self, include_system: bool = False) -> List[PackageInfo]:
        packages = self._pm_packages(not include_system)
        if include_system:
            # The combined command cannot tell us which entries are system
            # apps; mark them by comparing against the third-party set.
            third_party = {item.package for item in self._pm_packages(True)}
            for item in packages:
                item.system = item.package not in third_party
        times = self.package_times()
        for item in packages:
            stamps = times.get(item.package, {})
            item.install_time = stamps.get("install_time", "")
            item.last_update = stamps.get("last_update", "")
        return packages

    def package_details(self, package: str) -> PackageDetails:
        if not valid_package(package):
            raise AdbError(f"非法包名: {package}")
        details = parse_package_dump(self.run("shell", f"dumpsys package {package}", timeout=45))
        details.package = package
        return details

    def apk_paths(self, package: str) -> List[str]:
        if not valid_package(package):
            raise AdbError(f"非法包名: {package}")
        output = self.shell(f"pm path {package}", timeout=20)
        return [line.split(":", 1)[1].strip() for line in output.splitlines() if line.startswith("package:")]

    def foreground_package(self) -> str:
        try:
            return parse_foreground_package(self.shell("dumpsys activity activities", timeout=30))
        except AdbError:
            return ""

    def start_app(self, package: str) -> str:
        if not valid_package(package):
            raise AdbError(f"非法包名: {package}")
        try:
            output = self.shell(
                f"monkey -p {package} -c android.intent.category.LAUNCHER 1", timeout=30
            )
        except AdbError as exc:
            output = str(exc)
            if not self._monkey_launch_failed(output):
                raise
        if self._monkey_launch_failed(output):
            activity = self._resolve_activity(package)
            if not activity:
                raise AdbError(
                    f"{package} 没有可启动的 Activity（可能已停用，或只是系统占位包）"
                )
            # ``activity`` is validated by ``_resolve_activity``; the quotes keep a
            # nested-class ``$`` from being expanded by the device shell.
            output = self.shell(f"am start -n '{activity}'", timeout=30)
        return output.strip()

    @staticmethod
    def _monkey_launch_failed(output: str) -> bool:
        """True when ``monkey`` did not start the app.

        Covers "no launcher activity" and Android builds (notably MuMu
        Android 12) that ship without the ``monkey`` binary, so the caller can
        resolve the launcher Activity and start it with ``am`` instead.
        """
        lowered = output.lower()
        return (
            "no activities found" in lowered
            or "monkey aborted" in lowered
            or "monkey: inaccessible or not found" in lowered
            or "monkey: not found" in lowered
        )

    def _resolve_activity(self, package: str) -> str:
        try:
            output = self.shell(f"cmd package resolve-activity --brief {package}", timeout=20)
        except AdbError:
            try:
                output = self.shell(
                    f"pm resolve-activity --brief -c android.intent.category.LAUNCHER {package}",
                    timeout=20,
                )
            except AdbError:
                return ""
        for line in reversed(output.splitlines()):
            line = line.strip()
            if "/" in line and not line.startswith("priority="):
                if line.startswith(package + "/") and _ACTIVITY_RE.match(line):
                    return line
        return ""

    def force_stop(self, package: str) -> str:
        if not valid_package(package):
            raise AdbError(f"非法包名: {package}")
        return self.shell(f"am force-stop {package}", timeout=20).strip()

    def pull(self, remote: str, local: str, timeout: int = 300) -> str:
        parent = os.path.dirname(os.path.abspath(local))
        os.makedirs(parent, exist_ok=True)
        output = self.run("pull", remote, local, timeout=timeout)
        if not os.path.isfile(local):
            raise AdbError(f"拉取失败: {remote} -> {local} ({output.strip()})")
        return output.strip()

    def push(self, local: str, remote: str, timeout: int = 300) -> str:
        return self.run("push", local, remote, timeout=timeout).strip()

    def pull_apks(self, package: str, target_dir: str) -> List[str]:
        """Pull every split APK of a package. Returns local paths, base first."""
        os.makedirs(target_dir, exist_ok=True)
        paths = self.apk_paths(package)
        if not paths:
            raise AdbError(f"{package} 未返回 APK 路径（应用可能未安装）")
        local_paths: List[str] = []
        used_names = set()
        for remote in paths:
            name = os.path.basename(remote) or "base.apk"
            if name in used_names:
                name = f"{len(used_names)}_{name}"
            used_names.add(name)
            local = os.path.join(target_dir, name)
            self.pull(remote, local)
            local_paths.append(local)
        local_paths.sort(key=lambda path: (not os.path.basename(path).startswith("base"), path))
        return local_paths

    def frida_server(self) -> Tuple[bool, str]:
        """Return (running, description) for frida-server on the device."""
        try:
            output = self.shell("ps -A", timeout=15) or self.shell("ps", timeout=15)
        except AdbError:
            return False, "无法读取进程列表"
        for line in output.splitlines():
            if "frida-server" in line:
                parts = line.split()
                pid = parts[1] if len(parts) > 1 else "?"
                return True, f"frida-server 运行中 (PID {pid})"
        return False, "frida-server 未运行"

    def set_proxy(self, host_port: str) -> str:
        return self.shell(f"settings put global http_proxy {host_port}", timeout=15).strip()

    def clear_proxy(self) -> str:
        return self.shell("settings put global http_proxy :0", timeout=15).strip()

    def screen_on(self) -> bool:
        try:
            output = self.shell("dumpsys power", timeout=15)
        except AdbError:
            return False
        return "mWakefulness=Awake" in output

    def logcat_stream(
        self,
        on_line: Callable[[Dict[str, str]], None],
        stop_event,
        pid: Optional[int] = None,
        min_level: str = "V",
        tag_filter: str = "",
        text_filter: str = "",
        proc_holder: Optional[Dict[str, object]] = None,
    ) -> None:
        """Stream logcat until `stop_event` is set.

        Runs in the caller's thread. The caller may terminate the Popen
        object stored in `proc_holder["proc"]` to unblock readline() when no
        new log lines arrive.
        """
        if stop_event.is_set():
            return
        command = self._base() + ["logcat", "-v", "threadtime", "-T", "1"]
        if pid:
            command.append(f"--pid={pid}")
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc_holder is not None:
            proc_holder["proc"] = proc
        try:
            assert proc.stdout is not None
            for raw in iter(proc.stdout.readline, b""):
                if stop_event.is_set():
                    break
                line = _decode(raw)
                entry = parse_logcat_line(line)
                if entry and logcat_allowed(entry, min_level, tag_filter, text_filter):
                    on_line(entry)
        finally:
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def clear_logcat(self) -> str:
        return self.shell("logcat -c", timeout=15).strip()

    def reboot(self) -> None:
        self.run("reboot")


def parse_ps_frida(output: str) -> Optional[str]:
    for line in output.splitlines():
        if "frida-server" in line:
            parts = line.split()
            if len(parts) > 1:
                return parts[1]
    return None
