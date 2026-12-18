"""Stateful automation facade shared by the GUI and the MCP server.

The class wraps the existing ADB/Frida/APK modules and adds the pieces an AI
agent needs: device selection, app installation, emulator boot, HTTP capture
buffers, logcat cursors, UI automation, screenshots and report generation.

No Qt imports live here, so it can run inside a stdio MCP process.
"""
from __future__ import annotations

import base64
import json
import lzma
import os
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from typing import Callable, Deque, Dict, List, Optional, Sequence, Tuple

from .adb import Adb, AdbError, PackageInfo, find_adb, valid_package
from .api_proxy import ApiProxy, CertificateAuthority, ProxyError, coerce_headers, send_http_request
from .pure_x509 import subject_hash_old as _subject_hash_old
from .apk_analysis import (
    AnalysisResult,
    analyze,
    decompile_inputs,
    detect_jadx,
    export_html,
    export_json,
    load_custom_rules,
)
from .app_paths import APP_DIR, HAR_EXTENSIONS, RESOURCE_DIR, android_setup_hint, resolve_output_path
from .emulator import (
    EmulatorError,
    emulator_avd_name,
    find_emulator,
    install_apk,
    list_avds,
    log_tail,
    start_avd,
    stop_emulator,
    wait_for_boot,
)
from .frida_manager import FridaError, FridaManager
from .hook_catalog import HookInfo, discover_hooks, find_hook, read_script
from .hook_gen import generate as generate_hook_scripts
from .server_audit import (
    build_surface,
    host_matches,
    probe as probe_server,
    save_findings as save_server_findings,
)

BASE_DIR = APP_DIR
HOOK_DIR = os.path.join(BASE_DIR, "hook_scripts")
ANALYSIS_DIR = os.path.join(BASE_DIR, "analysis")
TOOLS_DIR = os.path.join(BASE_DIR, "tools")
FRIDA_SERVER_DIR = os.path.join(TOOLS_DIR, "frida-server")
BUNDLED_FRIDA_SERVER_DIR = os.path.join(RESOURCE_DIR, "tools", "frida-server")
PATTERNS_FILE = os.path.join(BASE_DIR, "patterns.json")

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
_ABI_ALIASES = {
    "x86_64": "x86_64",
    "x64": "x86_64",
    "arm64-v8a": "arm64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "armeabi-v7a": "arm",
    "arm": "arm",
    "x86": "x86",
}
MAX_TOOL_TEXT = 512 * 1024
MAX_CERT_BYTES = 4 * 1024 * 1024

# Android system trust store.  Android 14+ serves the same certificates from
# an APEX, so both paths have to be covered by the bind mount.
CA_SYSTEM_STORES = (
    "/system/etc/security/cacerts",
    "/apex/com.android.conscrypt/cacerts",
)
CA_STAGE_DIR = "/data/local/tmp/badger-cacerts"
CA_UPLOAD_DIR = "/data/local/tmp/badger-user-certs"
CA_PROXY_DIR = "/data/local/tmp/badger-proxy-certs"
_PEM_CERT_RE = re.compile(
    rb"-----BEGIN (?:TRUSTED )?CERTIFICATE-----(.*?)"
    rb"-----END (?:TRUSTED )?CERTIFICATE-----",
    re.DOTALL,
)


class AutomationError(RuntimeError):
    """User-actionable automation failure."""


def _truncate(value: object, limit: int = MAX_TOOL_TEXT) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    if len(text) > limit:
        return text[:limit] + f"\n...[truncated {len(text) - limit} chars]"
    return text


def _shell_single(command: str) -> str:
    """Quote one command for ``su -c`` without invoking a host shell."""
    return "'" + command.replace("'", "'\\''") + "'"


def parse_certificate_file(data: bytes) -> List[bytes]:
    """Return DER blobs from a PEM bundle or a single DER certificate.

    Burp exports ``cacert.der``; Yakit and most other tools export PEM/CRT
    text.  A PEM file may contain a chain, so every CERTIFICATE block is
    decoded and validated independently.
    """
    if not data:
        raise AutomationError("证书文件为空")
    if len(data) > MAX_CERT_BYTES:
        raise AutomationError(f"证书文件超过 {MAX_CERT_BYTES // 1024 // 1024} MB")

    blocks = _PEM_CERT_RE.findall(data)
    candidates: List[bytes] = []
    if blocks:
        for index, block in enumerate(blocks, 1):
            body = re.sub(rb"\s+", b"", block)
            try:
                candidates.append(base64.b64decode(body, validate=True))
            except Exception as exc:
                raise AutomationError(f"第 {index} 个 PEM 证书不是有效的 Base64") from exc
    else:
        candidates.append(data)

    certificates: List[bytes] = []
    for index, der in enumerate(candidates, 1):
        try:
            _subject_hash_old(der)
        except Exception as exc:
            raise AutomationError(
                f"证书解析失败（第 {index} 个）：请选择 PEM、CRT、CER 或 DER 格式的 X.509 证书"
            ) from exc
        if der not in certificates:
            certificates.append(der)
    if not certificates:
        raise AutomationError("证书文件中没有可用的 X.509 证书")
    return certificates


def _package_payload(item: PackageInfo) -> Dict[str, object]:
    return {
        "package": item.package,
        "apk_path": item.apk_path,
        "version_name": item.version_name,
        "version_code": item.version_code,
        "system": item.system,
        "pid": item.pid,
        "install_time": item.install_time,
        "last_update": item.last_update,
    }


def _device_payload(device) -> Dict[str, object]:
    return {
        "serial": device.serial,
        "state": device.state,
        "online": device.online,
        "model": device.model,
        "product": device.product,
        "device": device.device,
        "transport_id": device.transport_id,
        "label": device.label,
    }


class EventBuffer:
    """Thread-safe bounded event store with cursor semantics."""

    def __init__(self, maxlen: int = 2000):
        self._lock = threading.Lock()
        self._seq = 0
        self._items: Deque[dict] = deque(maxlen=maxlen)

    def add(self, event: dict) -> dict:
        with self._lock:
            self._seq += 1
            item = dict(event)
            item["id"] = self._seq
            item.setdefault("ts", time.time())
            self._items.append(item)
            return dict(item)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def get(self, item_id: int) -> Optional[dict]:
        with self._lock:
            for item in reversed(self._items):
                if int(item.get("id", 0)) == int(item_id):
                    return dict(item)
        return None

    def snapshot(self) -> List[dict]:
        with self._lock:
            return [dict(item) for item in self._items]

    @property
    def cursor(self) -> int:
        with self._lock:
            return self._seq

    def poll(self, after: int = 0, limit: int = 100) -> Dict[str, object]:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            items = [dict(item) for item in self._items if int(item.get("id", 0)) > int(after)]
            cursor = self._seq
        total = len(items)
        return {
            "events": items[:limit],
            "cursor": cursor,
            "returned": min(total, limit),
            "remaining": max(0, total - limit),
        }

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._items)


def frida_module_version() -> str:
    try:
        import frida  # type: ignore

        return str(getattr(frida, "__version__", ""))
    except Exception:
        return ""


def frida_server_assets() -> List[Dict[str, object]]:
    assets: List[Dict[str, object]] = []
    seen = set()
    for directory in (FRIDA_SERVER_DIR, BUNDLED_FRIDA_SERVER_DIR):
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".xz") or name in seen:
                continue
            match = re.match(r"frida-server-([0-9.]+)-android-(.+)\.xz$", name)
            if not match:
                continue
            seen.add(name)
            path = os.path.join(directory, name)
            assets.append(
                {
                    "file": path,
                    "version": match.group(1),
                    "abi": match.group(2),
                    "size": os.path.getsize(path),
                }
            )
    return assets


def _asset_for_abi(abi: str) -> Optional[str]:
    key = _ABI_ALIASES.get((abi or "").strip().lower(), "")
    if not key:
        return None
    version = frida_module_version()
    assets = frida_server_assets()
    for asset in assets:
        if asset["abi"] == key and (not version or asset["version"] == version):
            return str(asset["file"])
    for asset in assets:
        if asset["abi"] == key:
            return str(asset["file"])
    return None


def _frida_version_warning(asset: str) -> str:
    """Explain a frida-server / Python frida version mismatch, or return ''."""
    match = re.match(r"frida-server-([0-9.]+)-android-", os.path.basename(asset or ""))
    server = match.group(1) if match else ""
    client = frida_module_version()
    if server and client and server != client:
        return (
            f"frida-server {server} 与 Python frida {client} 版本不一致，连接大概率失败；"
            f"请放入 frida-server-{client}-android-<abi>.xz"
        )
    return ""


def _frida_root_mode(adb: Adb, auto_root: bool = True) -> str:
    """Return 'root', 'su', or '' after trying adb root."""
    if auto_root:
        try:
            adb.run("root", timeout=30)
            Adb(adb.adb_path, adb.serial).run("wait-for-device", timeout=60)
            time.sleep(1)
        except Exception:
            pass
    try:
        root_check = adb.shell("id", timeout=10)
    except AdbError:
        root_check = ""
    if "uid=0" in root_check:
        return "root"
    try:
        su_check = adb.shell("su -c id", timeout=15)
    except AdbError:
        su_check = ""
    if "uid=0" in su_check:
        return "su"
    return ""


def deploy_frida_server(adb: Adb, auto_root: bool = True) -> Dict[str, object]:
    """Deploy and start the bundled frida-server matching the device ABI."""
    running, message = adb.frida_server()
    if running:
        return {"serial": adb.serial, "started": False, "message": message}

    abi = adb.getprop("ro.product.cpu.abi").strip()
    asset = _asset_for_abi(abi)
    if not asset:
        raise AutomationError(
            f"未找到匹配 ABI={abi or '未知'} 的 frida-server 资产，"
            f"请把 frida-server 放到 {FRIDA_SERVER_DIR}"
        )

    version_warning = _frida_version_warning(asset)
    root_mode = _frida_root_mode(adb, auto_root)
    if not root_mode:
        raise AutomationError(
            "设备未 root（adb root 与 su 均不可用），frida-server 无法启动。"
            "请使用已 root 的真机或模拟器；模拟器可先执行 adb root，"
            "无 root 真机请改用 frida-gadget。"
        )

    temp_dir = os.path.join(BASE_DIR, ".build")
    os.makedirs(temp_dir, exist_ok=True)
    local_binary = os.path.join(temp_dir, f"frida-server-{abi.replace('-', '_')}")
    try:
        with lzma.open(asset, "rb") as source, open(local_binary, "wb") as target:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                target.write(chunk)
        adb.push(local_binary, "/data/local/tmp/frida-server", timeout=300)
        adb.shell("chmod 755 /data/local/tmp/frida-server", timeout=20)
    except (OSError, lzma.LZMAError, AdbError) as exc:
        raise AutomationError(f"部署 frida-server 失败: {exc}") from exc
    finally:
        try:
            os.unlink(local_binary)
        except OSError:
            pass

    command = "/data/local/tmp/frida-server >/dev/null 2>&1 &"
    if root_mode == "su":
        command = f"su -c '{command}'"
    start_error = ""
    try:
        adb.shell(command, timeout=20)
    except AdbError as exc:
        start_error = str(exc)

    deadline = time.time() + 10
    while time.time() < deadline:
        running, message = adb.frida_server()
        if running:
            break
        time.sleep(0.5)
    if not running:
        detail = f" ({start_error})" if start_error else ""
        hint = f" {version_warning}。" if version_warning else ""
        raise AutomationError(
            f"frida-server 启动失败: {message}{detail}. 模拟器可先执行 adb root；"
            f"真机需要 root 或可用的 su。{hint}"
        )
    return {
        "serial": adb.serial,
        "started": True,
        "message": message,
        "asset": os.path.basename(asset),
        "abi": abi,
        "root": root_mode,
        "version_warning": version_warning,
    }


class AutomationSession:
    """One local Android lab session. Not thread-safe across tool calls."""

    def __init__(
        self,
        adb_path: str = "",
        serial: str = "",
        hook_dir: str = HOOK_DIR,
        analysis_dir: str = ANALYSIS_DIR,
        patterns_file: str = PATTERNS_FILE,
        on_event: Optional[Callable[[dict], None]] = None,
    ):
        self.adb_path = adb_path or find_adb()
        self.serial = serial
        self.hook_dir = hook_dir
        self.analysis_dir = analysis_dir
        self.patterns_file = patterns_file
        self.emulator_path = ""
        self._on_event = on_event
        self.adb = Adb(self.adb_path, serial)
        self.frida = FridaManager(self._on_frida)
        self.capture = EventBuffer(maxlen=3000)
        self.proxy: Optional[ApiProxy] = None
        self._proxy_active = False
        self._proxy_frida = False
        self._proxy_ca_mounts: List[str] = []
        self.frida_events = EventBuffer(maxlen=2000)
        self.logcat = EventBuffer(maxlen=5000)
        self._active_package = ""
        self._capture_active = False
        self._logcat_stop = threading.Event()
        self._logcat_thread: Optional[threading.Thread] = None
        self._logcat_proc: Dict[str, object] = {}
        self._logcat_filter: Dict[str, object] = {}
        self._emulator_proc = None
        self._emulator_avd = ""
        self._emulator_serial = ""
        self._emulator_log_path = ""
        self._last_frida_start: Dict[str, object] = {}
        os.makedirs(self.analysis_dir, exist_ok=True)

    # ── infrastructure ────────────────────────────────────────────────

    def _emit(self, event: dict) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(event)
        except Exception:
            pass

    def _on_frida(self, event: dict) -> None:
        stored = self.frida_events.add(event)
        if event.get("kind") == "http":
            self.capture.add(event)
        if event.get("kind") == "detached":
            self._capture_active = False
        self._emit(stored)

    def _log(self, level: str, message: str, tag: str = "AI") -> dict:
        event = {"kind": "log", "level": level, "tag": tag, "msg": message}
        self._emit(event)
        return event

    def _require_adb(self) -> None:
        if not self.adb_path:
            raise AutomationError(
                "未找到 adb。请把 platform-tools 放在项目目录，或设置 adb 路径。"
            )

    def _select_first_online(self) -> str:
        self._require_adb()
        devices = Adb(self.adb_path, "").devices()
        online = [device for device in devices if device.online]
        if not online:
            raise AutomationError("没有在线设备。请启动模拟器或连接已授权的真机。")
        serial = online[0].serial
        self.set_serial(serial)
        return serial

    def set_serial(self, serial: str) -> str:
        serial = (serial or "").strip()
        if serial:
            self._require_adb()
            devices = Adb(self.adb_path, "").devices()
            match = next((device for device in devices if device.serial == serial), None)
            if match is None:
                raise AutomationError(f"设备不存在: {serial}")
            if not match.online:
                raise AutomationError(f"设备当前不可用: {serial} ({match.state})")
        if self.frida.attached:
            raise AutomationError("切换设备前请先停止 Frida 会话")
        self.stop_logcat()
        self.serial = serial
        self.adb = Adb(self.adb_path, serial)
        self._active_package = ""
        return serial

    @property
    def adb_online(self) -> bool:
        if not self.serial:
            return False
        try:
            devices = Adb(self.adb_path, "").devices()
            return any(device.serial == self.serial and device.online for device in devices)
        except Exception:
            return False

    def status(self) -> Dict[str, object]:
        adb_version = ""
        if self.adb_path:
            try:
                proc = subprocess.run(
                    [self.adb_path, "version"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=15,
                    creationflags=_CREATE_NO_WINDOW,
                )
                text = proc.stdout.decode("utf-8", errors="replace")
                adb_version = text.splitlines()[0].strip() if text.strip() else ""
            except Exception:
                adb_version = ""
        devices: List[Dict[str, object]] = []
        adb_error = ""
        try:
            if self.adb_path:
                devices = [_device_payload(device) for device in Adb(self.adb_path, "").devices()]
        except Exception as exc:
            adb_error = str(exc)
        emulator = find_emulator(self.emulator_path)
        return {
            "name": "Badger",
            "version": "1.3.9",
            "adb_path": self.adb_path,
            "adb_version": adb_version,
            "adb_error": adb_error,
            "devices": devices,
            "selected_serial": self.serial,
            "adb_online": self.adb_online,
            "frida_version": frida_module_version(),
            "frida_server_assets": frida_server_assets(),
            "frida_attached": self.frida.attached,
            "frida_package": self.frida.package,
            "frida_pid": self.frida.pid,
            "frida_scripts": self.frida.loaded_scripts,
            "capture_active": self._capture_active,
            "capture_events": self.capture.size,
            "proxy_active": self._proxy_active,
            "proxy_port": self.proxy.port if self.proxy else 0,
            "proxy_records": self.proxy.status()["records"] if self.proxy else 0,
            "logcat_running": bool(self._logcat_thread and self._logcat_thread.is_alive()),
            "emulator_path": emulator,
            "emulator_avd": self._emulator_avd,
            "active_package": self._active_package,
        }

    # ── devices and emulators ────────────────────────────────────────

    def list_devices(self) -> Dict[str, object]:
        self._require_adb()
        devices = Adb(self.adb_path, "").devices()
        if self.serial and not any(device.serial == self.serial for device in devices):
            self.serial = ""
            self.adb = Adb(self.adb_path, "")
        return {
            "devices": [_device_payload(device) for device in devices],
            "selected_serial": self.serial,
        }

    def connect_device(self, address: str) -> Dict[str, object]:
        self._require_adb()
        address = (address or "").strip()
        if not address:
            raise AutomationError("address 不能为空")
        if address.startswith("emulator-"):
            raise AutomationError("emulator-5554 由 AVD 自动注册，不需要 adb connect")
        output = Adb(self.adb_path, "").run("connect", address, timeout=30)
        if "connected" not in output.lower() and "already connected" not in output.lower():
            raise AutomationError(output.strip() or "adb connect 失败")
        deadline = time.time() + 15
        while time.time() < deadline:
            devices = Adb(self.adb_path, "").devices()
            target = next((device for device in devices if device.serial == address), None)
            if target and target.online:
                self.set_serial(address)
                return {"address": address, "output": output.strip(), "device": _device_payload(target)}
            time.sleep(1)
        raise AutomationError("已连接，但设备未进入 device 状态；请检查模拟器 ADB 调试开关")

    def list_emulators(self) -> Dict[str, object]:
        emulator = find_emulator(self.emulator_path)
        avds: List[str] = []
        error = ""
        if emulator:
            try:
                avds = list_avds(emulator)
            except Exception as exc:
                error = str(exc)
        return {
            "emulator_path": emulator,
            "avds": avds,
            "error": error,
            "hint": f"未安装时{android_setup_hint()}，或使用 Android Studio 的 emulator 与 system image。",
        }

    def start_emulator(
        self,
        avd: str,
        no_window: bool = False,
        wipe_data: bool = False,
        wait: bool = False,
        timeout: int = 180,
    ) -> Dict[str, object]:
        emulator = find_emulator(self.emulator_path)
        if not emulator:
            raise AutomationError(
                f"未找到 Android emulator。请{android_setup_hint()}，"
                "或在配置中填写 emulator 路径。"
            )
        log_path = os.path.join(self.analysis_dir, "emulator.log")
        info = start_avd(
            avd,
            emulator,
            no_window=no_window,
            wipe_data=wipe_data,
            log_path=log_path,
        )
        self._emulator_proc = info["process"]
        self._emulator_avd = str(info["avd"])
        self._emulator_log_path = str(info.get("log_path", ""))
        serial = str(info.get("serial", ""))
        self._emulator_serial = serial
        self._log("info", f"已启动 AVD {avd} ({serial})，等待 adb 注册", "Emulator")
        result: Dict[str, object] = {
            "avd": info["avd"],
            "command": info["command"],
            "log_path": info["log_path"],
            "serial": serial,
            "booted": False,
        }
        if wait:
            boot = self.wait_emulator(
                timeout=timeout,
                serial=serial,
                avd=str(info["avd"]),
            )
            result.update({"serial": boot.get("serial", serial), "booted": True, "boot": boot})
        return result

    def _emulator_exit_message(self) -> str:
        proc = self._emulator_proc
        poll = getattr(proc, "poll", None) if proc is not None else None
        if not callable(poll):
            return ""
        code = poll()
        if code is None:
            return ""
        tail = log_tail(self._emulator_log_path, 15)
        message = f"emulator 进程已退出 (code {code})"
        return f"{message}\n{tail}" if tail else message

    def wait_emulator(
        self,
        timeout: int = 180,
        serial: str = "",
        avd: str = "",
    ) -> Dict[str, object]:
        self._require_adb()
        deadline = time.time() + max(10, int(timeout))
        target = serial.strip()
        expected_avd = avd.strip()
        last_error = ""
        while time.time() < deadline:
            if not target or target == self._emulator_serial:
                exited = self._emulator_exit_message()
                if exited:
                    raise AutomationError(exited)
            devices = Adb(self.adb_path, "").devices()
            online = [device for device in devices if device.online]
            if not target:
                candidate = next((device for device in online if device.serial.startswith("emulator-")), None)
                if candidate is None:
                    candidate = next((device for device in online if self._is_emulator(device.serial)), None)
                target = candidate.serial if candidate else ""
            if target:
                selected = next((device for device in online if device.serial == target), None)
                if selected is not None:
                    try:
                        bound = Adb(self.adb_path, target)
                        if expected_avd:
                            try:
                                actual_avd = emulator_avd_name(bound)
                            except Exception:
                                actual_avd = ""
                            if actual_avd and actual_avd != expected_avd:
                                raise AutomationError(
                                    f"设备 {target} 实际是 AVD {actual_avd}，"
                                    f"不是请求的 {expected_avd}"
                                )
                        if bound.getprop("sys.boot_completed").strip() == "1":
                            self.set_serial(target)
                            summary = bound.device_summary()
                            summary["serial"] = target
                            summary["booted"] = True
                            return summary
                    except AutomationError:
                        raise
                    except Exception as exc:
                        last_error = str(exc)
            time.sleep(2)
        suffix = f"（最后错误: {last_error}）" if last_error else ""
        tail = log_tail(self._emulator_log_path, 15)
        if tail:
            suffix += f"\n{tail}"
        target_text = target or "未发现模拟器"
        raise AutomationError(f"等待模拟器启动超时 {timeout}s: {target_text}{suffix}")

    def _is_emulator(self, serial: str) -> bool:
        try:
            return Adb(self.adb_path, serial).getprop("ro.kernel.qemu").strip() == "1"
        except Exception:
            return False

    def stop_emulator(self, serial: str = "") -> Dict[str, object]:
        target = serial.strip() or self.serial
        if not target:
            raise AutomationError("未选择模拟器")
        if self.frida.attached:
            self.frida.stop()
        output = stop_emulator(Adb(self.adb_path, target), target)
        if self._emulator_proc is not None:
            try:
                self._emulator_proc.wait(timeout=5)
            except Exception:
                pass
        self._emulator_proc = None
        self._emulator_avd = ""
        self._emulator_serial = ""
        if self.serial == target:
            self.serial = ""
            self.adb = Adb(self.adb_path, "")
        return {"serial": target, "output": output}

    # ── apps ──────────────────────────────────────────────────────────

    def list_apps(self, include_system: bool = False) -> Dict[str, object]:
        adb = self._ensure_device()
        packages = adb.list_packages(include_system=include_system)
        return {
            "serial": adb.serial,
            "count": len(packages),
            "packages": [_package_payload(item) for item in packages],
        }

    def app_details(self, package: str) -> Dict[str, object]:
        if not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")
        adb = self._ensure_device()
        details = adb.package_details(package)
        return {
            "package": details.package or package,
            "version_name": details.version_name,
            "version_code": details.version_code,
            "code_path": details.code_path,
            "first_install": details.first_install,
            "last_update": details.last_update,
            "pid": adb.pidof(package),
            "foreground": adb.foreground_package(),
        }

    def install_app(self, apk_path: str, reinstall: bool = True) -> Dict[str, object]:
        adb = self._ensure_device()
        output = install_apk(adb, apk_path, reinstall=reinstall)
        return {"serial": adb.serial, "apk_path": os.path.abspath(apk_path), "output": output}

    def launch_app(self, package: str) -> Dict[str, object]:
        if not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")
        adb = self._ensure_device()
        output = adb.start_app(package)
        pid = adb.pidof(package)
        self._active_package = package
        return {"package": package, "pid": pid, "output": output}

    def stop_app(self, package: str) -> Dict[str, object]:
        if not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")
        adb = self._ensure_device()
        output = adb.force_stop(package)
        return {"package": package, "output": output}

    def _wait_online(self, serial: str, timeout: float = 45.0) -> bool:
        deadline = time.monotonic() + max(1.0, timeout)
        adb = Adb(self.adb_path, "")
        while time.monotonic() < deadline:
            try:
                devices = adb.devices()
            except AdbError:
                devices = []
            if any(device.serial == serial and device.online for device in devices):
                return True
            time.sleep(0.5)
        return False

    def _ensure_device(self) -> Adb:
        self._require_adb()
        if not self.serial:
            self._select_first_online()
        if not self._wait_online(self.serial, 5.0 if self.adb_online else 45.0):
            raise AutomationError(f"设备不在线: {self.serial}")
        return self.adb

    # ── Frida and captures ────────────────────────────────────────────

    def _hook_map(self) -> Dict[str, HookInfo]:
        return {hook.filename: hook for hook in discover_hooks(self.hook_dir)}

    def hooks(self) -> Dict[str, object]:
        hooks = discover_hooks(self.hook_dir)
        return {
            "hook_dir": self.hook_dir,
            "hooks": [
                {
                    "filename": hook.filename,
                    "title": hook.title,
                    "category": hook.category,
                    "description": hook.description,
                    "builtin": hook.builtin,
                }
                for hook in hooks
            ],
        }

    def _scripts_for_names(self, names: Optional[Sequence[str]]) -> List[Tuple[str, str]]:
        hooks = self._hook_map()
        selected = list(names or [])
        if not selected:
            return []
        scripts: List[Tuple[str, str]] = []
        missing: List[str] = []
        for name in selected:
            wanted = os.path.basename(str(name))
            hook = hooks.get(str(name).replace("\\", "/")) or hooks.get(wanted)
            if hook is None:
                hook = next(
                    (item for key, item in hooks.items() if key.rsplit("/", 1)[-1] == wanted),
                    None,
                )
            if hook is None:
                missing.append(str(name))
                continue
            scripts.append((hook.filename, read_script(hook.path)))
        if missing:
            raise AutomationError("脚本不存在: " + ", ".join(missing))
        return scripts

    def ensure_frida_server(self, auto_root: bool = True) -> Dict[str, object]:
        return deploy_frida_server(self._ensure_device(), auto_root)

    def start_session(
        self,
        package: str,
        mode: str = "spawn",
        scripts: Optional[Sequence[str]] = None,
        auto_start_server: bool = True,
    ) -> Dict[str, object]:
        if not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")
        adb = self._ensure_device()
        mode = (mode or "spawn").lower()
        if mode not in ("spawn", "attach"):
            raise AutomationError("mode 必须是 spawn 或 attach")
        if auto_start_server:
            self.ensure_frida_server()
        script_pairs = self._scripts_for_names(scripts)
        self.frida.dump_dir = os.path.join(self.analysis_dir, package, "dex_dump")
        if mode == "spawn":
            try:
                adb.force_stop(package)
            except AdbError:
                pass
        try:
            result = self.frida.start(package, mode == "spawn", script_pairs, adb.serial)
        except FridaError as exc:
            raise AutomationError(str(exc)) from exc
        self._active_package = package
        self._last_frida_start = dict(result)
        self._capture_active = any(name in {"http_trace.js"} for name, _ in script_pairs)
        return result

    def stop_session(self) -> Dict[str, object]:
        loaded = self.frida.loaded_scripts
        self.frida.stop()
        self._capture_active = False
        self._active_package = ""
        return {"stopped": True, "unloaded": loaded}

    def start_capture(
        self,
        package: str,
        mode: str = "spawn",
        scripts: Optional[Sequence[str]] = None,
        auto_start_server: bool = True,
        reset: bool = True,
    ) -> Dict[str, object]:
        selected = list(scripts or ["http_trace.js", "universal_ssl_bypass.js"])
        if "http_trace.js" not in selected:
            selected.insert(0, "http_trace.js")
        if reset:
            self.capture.clear()
        result = self.start_session(package, mode, selected, auto_start_server)
        self._capture_active = True
        return {
            "session": result,
            "capture_active": True,
            "hint": "操作 App 触发 API 后调用 capture_poll，使用返回的 cursor 继续增量读取。",
        }

    def capture_poll(self, after: int = 0, limit: int = 100) -> Dict[str, object]:
        result = self.capture.poll(after, limit)
        result["active"] = self._capture_active or self._proxy_active
        return result

    # ── HTTP(S) API proxy ─────────────────────────────────────────────

    def _on_proxy_record(self, event: dict) -> None:
        stored = self.capture.add(event)
        self._emit(stored)

    def proxy_start(
        self,
        port: int = 8899,
        package: str = "",
        mode: str = "spawn",
        install_ca: bool = True,
        set_proxy: bool = True,
        bypass_ssl: bool = True,
        auto_start_server: bool = True,
        upstream_proxy: Optional[Tuple[str, int]] = None,
    ) -> Dict[str, object]:
        """Start the local MITM proxy and point the emulator at it.

        Device traffic reaches the host through ``adb reverse``; the global
        proxy is set to ``127.0.0.1:<port>``.  When ``package`` is supplied,
        ``universal_ssl_bypass.js`` is injected so apps that pin certificates
        still complete the TLS handshake with the local CA.  When
        ``upstream_proxy`` is set, decrypted requests are forwarded to that
        Burp/Yakit HTTP proxy.
        """
        if not 1 <= int(port) <= 65535:
            raise AutomationError("代理端口必须在 1-65535 之间")
        adb = self._ensure_device()
        if self.proxy is not None:
            self.proxy_stop()
        # adb root may restart adbd and clear reverse forwards.  Obtain root
        # before creating the reverse tunnel, and verify it again after CA
        # installation below.
        if install_ca:
            self._root_available(adb)
        proxy = ApiProxy(
            port=int(port),
            ca_dir=os.path.join(self.analysis_dir, "proxy"),
            on_record=self._on_proxy_record,
            upstream_proxy=upstream_proxy,
        )
        status = proxy.start()
        self.proxy = proxy
        self._proxy_active = True
        self._proxy_frida = False
        self.capture.clear()

        reverse_ok = False
        reverse_error = ""
        try:
            reverse_ok = self._ensure_reverse(adb, proxy.port)
            if not reverse_ok:
                reverse_error = "adb reverse 未出现在 --list 输出中"
        except AdbError as exc:
            reverse_error = str(exc)

        proxy_set = False
        proxy_error = ""
        if not reverse_ok:
            self.proxy_stop()
            raise AutomationError(
                "adb reverse 失败，无法把模拟器流量转发到本机代理: " + (reverse_error or "未知错误")
            )
        if set_proxy:
            try:
                adb.shell(f"settings put global http_proxy 127.0.0.1:{proxy.port}", timeout=20)
                proxy_set = True
            except AdbError as exc:
                proxy_error = str(exc)

        ca_info: Dict[str, object] = {"installed": False}
        if install_ca:
            ca_info = self._install_proxy_ca(adb, proxy.ca.der_path)
            # _install_proxy_ca can invoke adb root (restarting adbd) on a
            # device that was not rooted yet; a restart silently drops every
            # reverse forward.  Re-create it and re-check the global proxy.
            try:
                reverse_ok = self._ensure_reverse(adb, proxy.port)
                if not reverse_ok:
                    reverse_error = "安装 CA 后 adb reverse 丢失且无法恢复"
            except AdbError as exc:
                reverse_ok = False
                reverse_error = str(exc)
            if not reverse_ok:
                self.proxy_stop()
                raise AutomationError(reverse_error)
            if set_proxy:
                try:
                    adb.shell(f"settings put global http_proxy 127.0.0.1:{proxy.port}", timeout=20)
                except AdbError as exc:
                    proxy_error = str(exc)

        frida_info: Dict[str, object] = {}
        if package and bypass_ssl:
            try:
                frida_info = self.start_session(
                    package,
                    mode,
                    ["universal_ssl_bypass.js"],
                    auto_start_server,
                )
                self._proxy_frida = True
            except Exception as exc:
                frida_info = {"error": str(exc)}

        hint_parts = []
        if not reverse_ok:
            hint_parts.append("adb reverse 失败: " + reverse_error)
        if not proxy_set:
            hint_parts.append("全局代理未设置: " + (proxy_error or "未知错误"))
        if package and not frida_info:
            hint_parts.append("未注入 SSL 绕过脚本")
        if not ca_info.get("installed"):
            hint_parts.append("CA 未安装，依赖 Frida SSL 绕过或手动信任")
        return {
            "proxy": status,
            "reverse": reverse_ok,
            "proxy_set": proxy_set,
            "ca": ca_info,
            "frida": frida_info,
            "active": True,
            "hint": "；".join(hint_parts) or "代理已生效；重启目标 App 后触发请求。",
        }

    def proxy_stop(self) -> Dict[str, object]:
        proxy = self.proxy
        if proxy is None or not (self._proxy_active or proxy.status().get("running")):
            self._proxy_active = False
            return {"stopped": False, "active": False, "detail": "代理未运行"}
        port = proxy.port
        errors: List[str] = []
        try:
            adb = self.adb
            adb.shell("settings put global http_proxy :0", timeout=15)
        except Exception as exc:
            errors.append(f"清除代理失败: {exc}")
        ca_result: Dict[str, object] = {}
        try:
            self.adb.shell(f"rm -rf {CA_PROXY_DIR}", timeout=10)
            ca_result = self._rebuild_ca_store(self.adb, include_proxy=False)
        except Exception as exc:
            errors.append(f"清理 CA 失败: {exc}")
        try:
            self.adb.run("reverse", "--remove", f"tcp:{port}", timeout=15)
        except Exception as exc:
            errors.append(f"移除 reverse 失败: {exc}")
        try:
            if self._proxy_frida:
                self.stop_session()
        except Exception as exc:
            errors.append(f"停止 Frida 失败: {exc}")
        try:
            proxy.stop()
        except Exception as exc:
            errors.append(f"停止代理失败: {exc}")
        self._proxy_active = False
        self._proxy_frida = False
        return {
            "stopped": True,
            "active": False,
            "port": port,
            "ca": ca_result,
            "errors": errors,
        }

    def proxy_status(self) -> Dict[str, object]:
        if self.proxy is None:
            return {"running": False, "active": False, "records": 0, "ca_cert": "", "ca_der": ""}
        status = self.proxy.status()
        status["active"] = self._proxy_active
        status["endpoints"] = len(self.proxy.endpoints())
        return status

    def _proxy_ca(self) -> CertificateAuthority:
        if self.proxy is not None:
            return self.proxy.ca
        return CertificateAuthority(os.path.join(self.analysis_dir, "proxy"))

    def proxy_ca_info(self) -> Dict[str, object]:
        """Return (and lazily generate) the local proxy CA used for HTTPS."""
        ca = self._proxy_ca()
        return {
            "cert": ca.cert_path,
            "der": ca.der_path,
            "hash": _subject_hash_old(ca.cert_der),
            "fingerprint": ca.ca_id,
            "subject": "Badger Local CA",
            "active": bool(self._proxy_active and self.proxy is not None),
        }

    def proxy_install_ca(self) -> Dict[str, object]:
        """Install the Badger proxy CA into the device trust store."""
        adb = self._ensure_device()
        ca = self._proxy_ca()
        result = self._install_proxy_ca(adb, ca.der_path)
        result["cert"] = ca.cert_path
        result["der"] = ca.der_path
        result["hash"] = _subject_hash_old(ca.cert_der)
        result["fingerprint"] = ca.ca_id
        return result

    def proxy_export_ca(self, path: str = "") -> Dict[str, object]:
        """Export the proxy CA as PEM or DER based on the target suffix."""
        ca = self._proxy_ca()
        target = os.path.abspath(path.strip()) if path.strip() else os.path.join(
            self.analysis_dir, "badger-ca.cer"
        )
        os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
        if target.lower().endswith((".pem", ".crt")):
            with open(ca.cert_path, "rb") as source, open(target, "wb") as handle:
                handle.write(source.read())
            fmt = "pem"
        else:
            if not target.lower().endswith(".cer"):
                target += ".cer"
            with open(ca.der_path, "rb") as source, open(target, "wb") as handle:
                handle.write(source.read())
            fmt = "der"
        return {
            "path": target,
            "format": fmt,
            "hash": _subject_hash_old(ca.cert_der),
            "fingerprint": ca.ca_id,
        }

    def proxy_endpoints(self) -> Dict[str, object]:
        if self.proxy is None:
            return {"endpoints": [], "count": 0, "active": False}
        endpoints = self.proxy.endpoints()
        return {"endpoints": endpoints, "count": len(endpoints), "active": self._proxy_active}

    def proxy_export_har(self, path: str = "") -> Dict[str, object]:
        if self.proxy is None:
            raise AutomationError("代理未运行，没有可导出的请求")
        target = path.strip()
        if not target:
            target = os.path.join(
                self.analysis_dir,
                "captures_" + time.strftime("%Y%m%d_%H%M%S") + ".har",
            )
        else:
            try:
                target = resolve_output_path(target, HAR_EXTENSIONS)
            except ValueError as exc:
                raise AutomationError(str(exc)) from exc
        try:
            saved = self.proxy.export_har(target)
        except OSError as exc:
            raise AutomationError(f"导出 HAR 失败: {exc}") from exc
        return {"path": saved, "entries": len(self.proxy.records()), "format": "har"}

    # ── AI-driven traffic (send / replay) ────────────────────────────

    def traffic_search(
        self,
        host: str = "",
        method: str = "",
        contains: str = "",
        status: int = 0,
        source: str = "",
        after: int = 0,
        limit: int = 100,
    ) -> Dict[str, object]:
        """Filter captured HTTP events without returning full bodies."""
        needle = contains.strip().lower()
        method = method.strip().upper()
        source = source.strip().lower()
        host_needle = host.strip().lower()
        limit = max(1, min(int(limit), 500))
        matched = []
        for item in self.capture.snapshot():
            if int(item.get("id", 0)) <= int(after):
                continue
            if method and str(item.get("method", "")).upper() != method:
                continue
            if source and str(item.get("source", "")).lower() != source:
                continue
            if host_needle and host_needle not in str(item.get("host", "")).lower():
                continue
            try:
                if status and int(item.get("status", 0) or 0) != int(status):
                    continue
            except (TypeError, ValueError):
                continue
            if needle and needle not in (
                f"{item.get('method', '')} {item.get('url', '')} {item.get('source', '')}"
            ).lower():
                continue
            matched.append(
                {
                    "id": item.get("id"),
                    "time": item.get("time", ""),
                    "method": item.get("method", ""),
                    "url": item.get("url", ""),
                    "host": item.get("host", ""),
                    "status": item.get("status", 0),
                    "ms": item.get("ms", 0),
                    "source": item.get("source", ""),
                    "bytes": len(str(item.get("resp_body", "")).encode("utf-8")),
                    "error": item.get("error", ""),
                }
            )
        return {
            "events": matched[:limit],
            "total": len(matched),
            "cursor": self.capture.cursor,
            "hint": "用 traffic_get(id) 取完整请求/响应，http_replay(id, ...) 改包重放。",
        }

    def traffic_get(self, event_id: int) -> Dict[str, object]:
        record = self.capture.get(int(event_id))
        if record is None:
            raise AutomationError(f"没有 id={event_id} 的请求，先 traffic_search / capture_poll 拿 id")
        return record

    def traffic_send(
        self,
        method: str,
        url: str,
        headers=None,
        body: str = "",
        body_base64: bool = False,
        timeout: float = 30.0,
        verify_tls: bool = False,
        follow_redirects: bool = False,
        source: str = "mcp",
    ) -> Dict[str, object]:
        try:
            record = send_http_request(
                method,
                url,
                headers=headers,
                body=body,
                body_base64=body_base64,
                timeout=timeout,
                verify_tls=verify_tls,
                follow_redirects=follow_redirects,
                source=source,
            )
        except ProxyError as exc:
            raise AutomationError(str(exc)) from exc
        stored = self.capture.add(record)
        if self.proxy is not None:
            self.proxy.remember(stored)
        return stored

    def traffic_replay(
        self,
        event_id: int = 0,
        method: str = "",
        url: str = "",
        headers=None,
        body: Optional[str] = None,
        set_headers=None,
        remove_headers: Optional[List[str]] = None,
        body_base64: bool = False,
        timeout: float = 30.0,
        verify_tls: bool = False,
        follow_redirects: bool = False,
    ) -> Dict[str, object]:
        base = self.capture.get(int(event_id)) if event_id else None
        if base is None:
            raise AutomationError("http_replay 需要有效的 id（先用 traffic_search / capture_poll 查询）")
        method_now = (method or str(base.get("method", "GET"))).upper()
        url_now = url or str(base.get("url", ""))
        if headers is not None:
            merged = coerce_headers(headers)
        else:
            merged = coerce_headers(str(base.get("req_headers", "")))
            if set_headers:
                overrides = coerce_headers(set_headers)
                names = {name.lower() for name, _ in overrides}
                merged = [(k, v) for k, v in merged if k.lower() not in names] + overrides
            if remove_headers:
                drop = {str(name).strip().lower() for name in remove_headers}
                merged = [(k, v) for k, v in merged if k.lower() not in drop]
        body_now = base.get("req_body", "") if body is None else body
        try:
            record = send_http_request(
                method_now,
                url_now,
                headers=merged,
                body=str(body_now or ""),
                body_base64=body_base64,
                timeout=timeout,
                verify_tls=verify_tls,
                follow_redirects=follow_redirects,
                source="mcp-replay",
            )
        except ProxyError as exc:
            raise AutomationError(str(exc)) from exc
        record["replay_of"] = int(event_id)
        stored = self.capture.add(record)
        if self.proxy is not None:
            self.proxy.remember(stored)
        return stored

    # ── server-side API testing (MCP) ─────────────────────────────────

    def api_surface(self, host: str = "", source: str = "", limit: int = 200) -> Dict[str, object]:
        """Group captured traffic into an endpoint/parameter inventory."""
        records = self.capture.snapshot()
        if source.strip():
            wanted = source.strip().lower()
            records = [item for item in records if str(item.get("source", "")).lower() == wanted]
        return build_surface(records, host=host, limit=limit)

    def api_scan(
        self,
        ids: Optional[Sequence[int]] = None,
        host: str = "",
        checks: Optional[Sequence[str]] = None,
        max_requests: int = 30,
        timeout: float = 15.0,
        package: str = "",
    ) -> Dict[str, object]:
        """Probe captured endpoints: auth drop, IDOR, CORS, methods, error leaks."""
        records = self.capture.snapshot()
        wanted_ids = {int(value) for value in (ids or []) if str(value).strip()}
        if wanted_ids:
            records = [item for item in records if int(item.get("id", 0) or 0) in wanted_ids]
        if host.strip():
            records = [item for item in records if host_matches(host, str(item.get("url", "")))]
        if not records:
            raise AutomationError("没有匹配的捕获记录；先用 traffic_search / proxy_start / http_send 产生流量")
        package_name = package.strip()
        if package_name and not valid_package(package_name):
            raise AutomationError(f"包名不合法: {package_name}")
        result = probe_server(self, records, checks=checks, max_requests=max_requests, timeout=timeout)
        if package_name:
            result["path"] = save_server_findings(self.analysis_dir, package_name, result)
        return result

    @staticmethod
    def _ca_mounts(adb: Adb) -> List[str]:
        try:
            text = adb.shell(
                "cat /proc/self/mountinfo 2>/dev/null | grep badger-cacerts || true",
                timeout=10,
            )
        except AdbError:
            return []
        mounts = []
        for line in text.splitlines():
            fields = line.split()
            if len(fields) >= 5 and fields[4].startswith("/"):
                mounts.append(fields[4])
        return mounts

    def _cleanup_ca_mounts(self, adb: Adb) -> List[str]:
        removed = []
        for mount in self._ca_mounts(adb):
            try:
                adb.shell(f"umount {mount}", timeout=15)
                removed.append(mount)
            except AdbError:
                pass
        self._proxy_ca_mounts = []
        return removed

    @staticmethod
    def _ca_files(adb: Adb, directory: str) -> List[str]:
        try:
            text = adb.shell(f"ls {directory}/*.0 2>/dev/null || true", timeout=10)
        except AdbError:
            return []
        return [line.strip() for line in text.splitlines() if line.strip().endswith(".0")]

    def _root_available(self, adb: Adb) -> bool:
        try:
            if adb.shell("id -u", timeout=10).strip() == "0":
                return True
        except AdbError:
            return False
        try:
            adb.run("root", timeout=20)
            self._wait_online(adb.serial, 30.0)
        except AdbError:
            return False
        try:
            return adb.shell("id -u", timeout=10).strip() == "0"
        except AdbError:
            return False

    @staticmethod
    def _reverse_present(adb: Adb, port: int) -> bool:
        try:
            listing = adb.run("reverse", "--list", timeout=10)
        except AdbError:
            return False
        return f"tcp:{int(port)}" in listing

    def _ensure_reverse(self, adb: Adb, port: int) -> bool:
        if self._reverse_present(adb, port):
            return True
        try:
            adb.run("reverse", f"tcp:{int(port)}", f"tcp:{int(port)}", timeout=20)
        except AdbError:
            return False
        return self._reverse_present(adb, port)

    def _rebuild_ca_store(self, adb: Adb, include_proxy: bool) -> Dict[str, object]:
        """Rebuild and bind-mount one trust store containing all custom CAs.

        The staging directory is rebuilt from the stock store plus every
        uploaded certificate (and the proxy CA while a proxy session is
        active).  Unmounting first is important: deleting files in a mounted
        staging directory would empty the live trust store.
        """
        uploads = self._ca_files(adb, CA_UPLOAD_DIR)
        proxies = self._ca_files(adb, CA_PROXY_DIR) if include_proxy else []

        if not uploads and not proxies:
            self._cleanup_ca_mounts(adb)
            if self._ca_mounts(adb):
                return {
                    "active": False,
                    "mounted": [],
                    "detail": "旧证书挂载卸载失败；未删除暂存目录，请重启设备后重试",
                }
            try:
                adb.shell(f"rm -rf {CA_STAGE_DIR}", timeout=20)
            except AdbError:
                pass
            return {"active": False, "mounted": [], "detail": "没有需要挂载的证书"}

        self._cleanup_ca_mounts(adb)
        if self._ca_mounts(adb):
            return {
                "active": False,
                "mounted": [],
                "detail": "旧证书挂载卸载失败；为保护系统信任库已中止，请重启设备后重试",
            }
        try:
            adb.shell(f"rm -rf {CA_STAGE_DIR} && mkdir -p {CA_STAGE_DIR}", timeout=20)
            for store in CA_SYSTEM_STORES:
                adb.shell(f"cp {store}/*.0 {CA_STAGE_DIR}/ 2>/dev/null || true", timeout=30)
            for directory, files in ((CA_UPLOAD_DIR, uploads), (CA_PROXY_DIR, proxies)):
                if files:
                    adb.shell(f"cp {directory}/*.0 {CA_STAGE_DIR}/ 2>/dev/null || true", timeout=30)
            adb.shell(f"chmod 644 {CA_STAGE_DIR}/*.0 2>/dev/null || true", timeout=20)
            # Files copied into /data/local/tmp get shell_data_file.  Chrome
            # and system_app are denied reading that label when SELinux is
            # enforcing, so match the stock trust-store label before mounting.
            adb.shell(
                f"chcon u:object_r:system_file:s0 {CA_STAGE_DIR} {CA_STAGE_DIR}/*.0 "
                "2>/dev/null || true",
                timeout=20,
            )
        except AdbError as exc:
            return {"active": False, "mounted": [], "detail": f"准备证书目录失败: {exc}"}

        names = []
        for item in uploads + proxies:
            name = os.path.basename(item)
            if name and name not in names:
                names.append(name)
        mounted: List[str] = []
        for store in CA_SYSTEM_STORES:
            try:
                adb.shell(f"mount --bind {CA_STAGE_DIR} {store}", timeout=20)
                listing = adb.shell(f"ls -1 {store} 2>/dev/null || true", timeout=10)
                live = store in self._ca_mounts(adb)
            except AdbError:
                listing = ""
                live = False
            present = set(line.strip() for line in listing.splitlines() if line.strip())
            if live and names and all(name in present for name in names):
                mounted.append(store)

        if not mounted:
            self._cleanup_ca_mounts(adb)
            return {
                "active": False,
                "mounted": [],
                "detail": "root 可用但 bind mount 失败；请确认模拟器允许 adb root。",
            }
        detail = "系统信任库已临时挂载；重启目标 App 后生效"
        if len(mounted) < len(CA_SYSTEM_STORES):
            detail += "（部分系统路径不可用）"
        return {"active": True, "mounted": mounted, "detail": detail}

    def _install_user_certs(
        self, adb: Adb, names: Sequence[str], source_dir: str = CA_UPLOAD_DIR
    ) -> Dict[str, object]:
        installed = []
        errors = []
        for name in names:
            source = f"{source_dir}/{name}"
            target = f"/data/misc/user/0/cacerts-added/{name}"
            command = (
                "mkdir -p /data/misc/user/0/cacerts-added && "
                f"cp {source} {target} && chmod 644 {target}"
            )
            try:
                adb.shell("su -c " + _shell_single(command), timeout=20)
                check = adb.shell(f"ls {target} 2>/dev/null || true", timeout=10)
                if name in check:
                    installed.append(name)
                else:
                    errors.append(name)
            except AdbError as exc:
                errors.append(f"{name}: {exc}")
        if installed:
            detail = (
                "已写入用户 CA 库；Android 7+ 的 targetSdk>=24 应用默认不信任，"
                "建议使用系统证书或启用 Frida SSL 绕过。"
            )
            if errors:
                detail += "；部分证书失败: " + "；".join(errors)
            return {
                "installed": True,
                "store": "user",
                "names": installed,
                "detail": detail,
            }
        return {
            "installed": False,
            "store": "user",
            "names": [],
            "detail": "无法写入用户 CA 库（需要 root 或可用的 su）"
            + ("；" + "；".join(errors) if errors else ""),
        }

    def install_ca_certificate(self, cert_path: str) -> Dict[str, object]:
        """Install one or more user-supplied CA certificates into Android.

        Accepts PEM/CRT/CER/DER.  With adb root the certificates are merged
        with the stock store and bind-mounted over both
        ``/system/etc/security/cacerts`` and the Android 14+ APEX store.  The
        uploaded files are kept in ``CA_UPLOAD_DIR`` so starting or stopping
        the Badger proxy rebuilds the same combined store instead of hiding
        the user's Burp/Yakit CA.
        """
        path = os.path.abspath(cert_path)
        if not os.path.isfile(path):
            raise AutomationError(f"证书文件不存在: {cert_path}")
        if os.path.getsize(path) > MAX_CERT_BYTES:
            raise AutomationError(f"证书文件超过 {MAX_CERT_BYTES // 1024 // 1024} MB")
        try:
            with open(path, "rb") as handle:
                certificates = parse_certificate_file(handle.read())
        except OSError as exc:
            raise AutomationError(f"读取证书失败: {exc}") from exc

        adb = self._ensure_device()
        try:
            adb.shell(f"mkdir -p {CA_UPLOAD_DIR}", timeout=20)
        except AdbError as exc:
            raise AutomationError(f"创建证书目录失败: {exc}") from exc

        entries = []
        try:
            with tempfile.TemporaryDirectory(prefix="badger-cert-") as temp_dir:
                for der in certificates:
                    name = _subject_hash_old(der) + ".0"
                    if any(item["name"] == name for item in entries):
                        continue
                    local_path = os.path.join(temp_dir, name)
                    with open(local_path, "wb") as handle:
                        handle.write(der)
                    adb.push(local_path, f"{CA_UPLOAD_DIR}/{name}", timeout=30)
                    entries.append({"name": name, "hash": name[:-2]})
        except (OSError, AdbError) as exc:
            raise AutomationError(f"推送证书失败: {exc}") from exc

        if not entries:
            raise AutomationError("证书文件中没有可安装的证书")
        names = [item["name"] for item in entries]
        store_error = ""
        root = self._root_available(adb)
        if root:
            store = self._rebuild_ca_store(
                adb, include_proxy=bool(self.proxy is not None and self._proxy_active)
            )
            if store.get("active"):
                detail = str(store.get("detail", ""))
                detail += "；设备重启后需重新安装"
                for item in entries:
                    item["store"] = ",".join(store.get("mounted", []))
                return {
                    "installed": True,
                    "trusted": True,
                    "store": ",".join(store.get("mounted", [])),
                    "store_kind": "system",
                    "certificates": entries,
                    "count": len(entries),
                    "detail": detail,
                }
            store_error = str(store.get("detail", ""))

        user = self._install_user_certs(adb, names)
        if user.get("installed"):
            installed_names = set(user.get("names", []))
            entries = [item for item in entries if item["name"] in installed_names]
            for item in entries:
                item["store"] = "user"
            detail = str(user.get("detail", ""))
            if len(entries) < len(names):
                detail += f"；{len(names) - len(entries)} 张证书写入失败"
            if root and store_error:
                detail = f"{detail}；系统挂载失败: {store_error}"
            return {
                "installed": True,
                "trusted": False,
                "store": "user",
                "store_kind": "user",
                "certificates": entries,
                "count": len(entries),
                "detail": detail,
            }
        return {
            "installed": False,
            "trusted": False,
            "store": "",
            "certificates": entries,
            "count": len(entries),
            "detail": str(user.get("detail", "证书安装失败")),
        }

    def _install_proxy_ca(self, adb: Adb, der_path: str) -> Dict[str, object]:
        """Install the local proxy CA alongside any uploaded certificates."""
        if not os.path.isfile(der_path):
            return {"installed": False, "detail": "CA 文件不存在"}
        hash_name = "badger-ca.0"
        try:
            with open(der_path, "rb") as handle:
                hash_name = _subject_hash_old(handle.read()) + ".0"
        except Exception:
            pass
        try:
            adb.shell(f"rm -rf {CA_PROXY_DIR} && mkdir -p {CA_PROXY_DIR}", timeout=20)
            adb.push(der_path, f"{CA_PROXY_DIR}/{hash_name}", timeout=30)
        except AdbError as exc:
            return {"installed": False, "detail": f"推送 CA 失败: {exc}"}

        if self._root_available(adb):
            store = self._rebuild_ca_store(adb, include_proxy=True)
            self._proxy_ca_mounts = list(store.get("mounted", []))
            if store.get("active"):
                return {
                    "installed": True,
                    "trusted": True,
                    "store": ",".join(store.get("mounted", [])),
                    "store_kind": "system",
                    "name": hash_name,
                    "detail": "系统信任库已临时挂载；重启目标 App 后生效，"
                    "停止代理会卸载 Badger CA，手动安装的证书会保留。",
                }
            return {
                "installed": False,
                "trusted": False,
                "name": hash_name,
                "detail": str(store.get("detail", "root 可用但 bind mount 失败")),
            }

        user = self._install_user_certs(adb, [hash_name], source_dir=CA_PROXY_DIR)
        if user.get("installed"):
            return {
                "installed": True,
                "trusted": False,
                "store": "user",
                "store_kind": "user",
                "name": hash_name,
                "detail": str(user.get("detail", "")),
            }
        return {
            "installed": False,
            "trusted": False,
            "name": hash_name,
            "detail": str(user.get("detail", "无法写入系统/用户 CA 库")),
        }

    def stop_capture(self) -> Dict[str, object]:
        total = self.capture.size
        self.stop_session()
        return {"stopped": True, "buffered": total}

    def inject_script(self, name: str, source: str = "") -> Dict[str, object]:
        if source.strip():
            script_source = source
            script_name = name or "inline.js"
        else:
            hook = find_hook(self.hook_dir, name)
            if hook is None:
                raise AutomationError(f"脚本不存在: {name}")
            script_source = read_script(hook.path)
            script_name = hook.filename
        if not self.frida.attached:
            raise AutomationError("尚未启动 Frida 会话")
        self.frida.load_script(script_name, script_source)
        return {"loaded": script_name, "scripts": self.frida.loaded_scripts}

    # ── logcat ────────────────────────────────────────────────────────

    def start_logcat(
        self,
        package: str = "",
        pid: Optional[int] = None,
        min_level: str = "V",
        tag: str = "",
        text: str = "",
    ) -> Dict[str, object]:
        adb = self._ensure_device()
        self.stop_logcat()
        if package and not pid:
            pid = adb.pidof(package)
        self._logcat_stop = threading.Event()
        self._logcat_proc = {}
        self._logcat_filter = {
            "package": package,
            "pid": pid,
            "min_level": min_level,
            "tag": tag,
            "text": text,
        }

        def on_line(entry: dict) -> None:
            self.logcat.add(entry)

        def worker() -> None:
            try:
                adb.logcat_stream(
                    on_line,
                    self._logcat_stop,
                    pid=pid,
                    min_level=min_level,
                    tag_filter=tag,
                    text_filter=text,
                    proc_holder=self._logcat_proc,
                )
            except Exception as exc:
                self._log( "warning", f"Logcat 结束: {exc}", "Logcat")

        thread = threading.Thread(target=worker, name="badger-logcat", daemon=True)
        self._logcat_thread = thread
        thread.start()
        time.sleep(0.3)
        return {
            "serial": adb.serial,
            "running": thread.is_alive(),
            "filter": self._logcat_filter,
        }

    def poll_logcat(self, after: int = 0, limit: int = 200) -> Dict[str, object]:
        return self.logcat.poll(after, limit)

    def stop_logcat(self) -> Dict[str, object]:
        if self._logcat_thread is None:
            return {"stopped": False}
        self._logcat_stop.set()
        proc = self._logcat_proc.get("proc")
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass
        thread = self._logcat_thread
        thread.join(timeout=3)
        was_running = thread.is_alive()
        self._logcat_thread = None
        self._logcat_proc = {}
        return {"stopped": True, "still_running": was_running}

    # ── APK / reverse engineering ────────────────────────────────────

    def pull_apks(self, package: str, output_dir: str = "") -> Dict[str, object]:
        if not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")
        adb = self._ensure_device()
        work = output_dir.strip() or os.path.join(self.analysis_dir, package, "apk")
        files = adb.pull_apks(package, work)
        return {"package": package, "directory": os.path.abspath(work), "apk_files": files}

    def analyze_apk(
        self,
        package: str = "",
        apk_path: str = "",
        output_dir: str = "",
        use_jadx: bool = True,
        jadx_path: str = "",
        top: int = 40,
    ) -> Dict[str, object]:
        package = str(package or "").strip()
        if package and not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")
        files: List[str] = []
        if apk_path:
            target = os.path.abspath(os.path.expanduser(apk_path))
            if os.path.isdir(target):
                files = [
                    os.path.join(target, name)
                    for name in sorted(os.listdir(target))
                    if name.lower().endswith(".apk")
                ]
            elif os.path.isfile(target):
                files = [target]
            else:
                raise AutomationError(f"APK 路径不存在: {target}")
        elif package:
            pulled = self.pull_apks(package)
            files = list(pulled["apk_files"])
            output_dir = output_dir or str(pulled["directory"]).rsplit(os.sep, 1)[0]
        else:
            raise AutomationError("package 与 apk_path 至少提供一个")
        if not files:
            raise AutomationError("没有找到 APK 文件")
        target_package = package.strip() or os.path.splitext(os.path.basename(files[0]))[0] or "unknown"
        work = output_dir.strip() or os.path.join(self.analysis_dir, target_package)
        rules = load_custom_rules(self.patterns_file)
        logs: List[str] = []

        def log(message: str) -> None:
            logs.append(str(message))

        result = analyze(
            target_package,
            files,
            work,
            jadx_path=jadx_path,
            use_jadx=use_jadx,
            custom_rules=rules,
            log=log,
        )
        findings_json = os.path.join(work, "findings.json")
        report_html = os.path.join(work, "report.html")
        export_json(result, findings_json)
        export_html(result, report_html)
        native_json = ""
        if result.native:
            native_json = os.path.join(work, "native_audit.json")
            with open(native_json, "w", encoding="utf-8") as handle:
                json.dump(result.native, handle, ensure_ascii=False, indent=2)
        findings = [finding.to_dict() for finding in result.sorted_findings()[: max(1, min(int(top), 200))]]
        for item in findings:
            item["match"] = _truncate(item.get("match", ""), 500)
            item["context"] = _truncate(item.get("context", ""), 1000)
        return {
            "package": result.package,
            "apk_files": result.apk_files,
            "scanned_files": result.scanned_files,
            "finding_count": len(result.findings),
            "counts": result.counts(),
            "native": result.native,
            "errors": result.errors,
            "elapsed": round(result.elapsed, 2),
            "decompiled_dir": result.decompiled_dir,
            "dumped_dex_files": result.dumped_dex_files,
            "dumped_decompiled_dir": result.dumped_decompiled_dir,
            "dumped_java_files": result.dumped_java_files,
            "merged_java_files": result.merged_java_files,
            "overwritten_java_files": result.overwritten_java_files,
            "findings_json": os.path.abspath(findings_json),
            "native_json": os.path.abspath(native_json) if native_json else "",
            "report_html": os.path.abspath(report_html),
            "findings": findings,
            "log_tail": logs[-5:],
        }

    def decompile_apk(
        self,
        package: str = "",
        apk_path: str = "",
        output_dir: str = "",
        jadx_path: str = "",
        clean: bool = False,
        timeout: int = 1800,
    ) -> Dict[str, object]:
        """Run jadx on an APK (or pulled APKs) and return the source tree summary."""
        files: List[str] = []
        if apk_path:
            target = os.path.abspath(os.path.expanduser(apk_path))
            if os.path.isdir(target):
                files = [
                    os.path.join(target, name)
                    for name in sorted(os.listdir(target))
                    if name.lower().endswith(".apk")
                ]
            elif os.path.isfile(target):
                files = [target]
            else:
                raise AutomationError(f"APK 路径不存在: {target}")
        elif package:
            pulled = self.pull_apks(package)
            files = list(pulled["apk_files"])
        else:
            raise AutomationError("package 与 apk_path 至少提供一个")
        if not files:
            raise AutomationError("没有找到 APK 文件")
        target_package = package.strip() or os.path.splitext(os.path.basename(files[0]))[0] or "unknown"
        work = output_dir.strip() or os.path.join(self.analysis_dir, target_package, "jadx")
        work = os.path.abspath(work)
        if not detect_jadx(jadx_path):
            raise AutomationError("未找到 jadx：安装 tools/jadx（或 jadx_setup）或用 jadx_path 指定 jadx.bat/jadx")
        logs: List[str] = []
        started = time.time()
        ok = decompile_inputs(
            files,
            work,
            jadx_path,
            logs.append,
            timeout=max(60, min(int(timeout or 1800), 7200)),
            clean_output=bool(clean),
        )
        sources = os.path.join(work, "sources")
        java_files = 0
        for base, _dirs, names in os.walk(sources):
            java_files += sum(1 for name in names if name.endswith(".java"))
        if not ok:
            raise AutomationError("jadx 未产出源码: " + (logs[-1] if logs else "未知错误"))
        packages = sorted(
            {
                "/".join(os.path.relpath(base, sources).split(os.sep)[:2])
                for base, _dirs, names in os.walk(sources)
                if any(name.endswith(".java") for name in names)
            }
            - {"."}
        )
        return {
            "ok": True,
            "package": target_package,
            "apk_files": files,
            "output_dir": work,
            "sources": sources,
            "java_files": java_files,
            "packages": packages[:80],
            "elapsed": round(time.time() - started, 2),
            "log_tail": logs[-8:],
            "note": "用 analysis_files/analysis_read/analysis_search 读取源码，再 hook_generate 生成脚本。",
        }

    def hook_generate(
        self,
        package: str,
        topics: Optional[Sequence[str]] = None,
        class_filter: str = "",
        method_filter: str = "",
        max_targets: int = 60,
        output_dir: str = "",
        sources_dir: str = "",
    ) -> Dict[str, object]:
        """Generate Frida scripts from decompiled Java sources."""
        if not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")
        sources = (
            os.path.abspath(os.path.expanduser(sources_dir.strip()))
            if sources_dir.strip()
            else os.path.join(self.analysis_dir, package, "jadx", "sources")
        )
        if not os.path.isdir(sources):
            raise AutomationError("未找到反编译源码；先运行 apk_decompile(package) 或 apk_analyze(use_jadx=true)")
        target = output_dir.strip() or os.path.join(self.hook_dir, "generated")
        try:
            return generate_hook_scripts(
                sources,
                package,
                target,
                topics=topics,
                class_filter=class_filter,
                method_filter=method_filter,
                max_targets=max(1, min(int(max_targets or 60), 200)),
            )
        except (ValueError, FileNotFoundError) as exc:
            raise AutomationError(str(exc)) from exc

    # ── UI automation and screenshots ─────────────────────────────────

    def shell(self, command: str, timeout: int = 60) -> Dict[str, object]:
        if not command.strip():
            raise AutomationError("command 不能为空")
        adb = self._ensure_device()
        output = adb.shell(command, timeout=timeout)
        return {"serial": adb.serial, "command": command, "output": _truncate(output)}

    def ui_dump(self) -> Dict[str, object]:
        adb = self._ensure_device()
        work = os.path.join(self.analysis_dir, "ui")
        os.makedirs(work, exist_ok=True)
        local = os.path.join(work, "window.xml")
        remote = "/sdcard/badger_window.xml"
        adb.shell(f"uiautomator dump {remote}", timeout=60)
        adb.pull(remote, local, timeout=60)
        try:
            with open(local, "r", encoding="utf-8", errors="replace") as handle:
                xml = handle.read()
        except OSError as exc:
            raise AutomationError(f"读取 UI dump 失败: {exc}") from exc
        return {"serial": adb.serial, "path": os.path.abspath(local), "xml": _truncate(xml)}

    def ui_tap(self, x: int, y: int) -> Dict[str, object]:
        adb = self._ensure_device()
        if int(x) < 0 or int(y) < 0:
            raise AutomationError("坐标必须为非负整数")
        output = adb.shell(f"input tap {int(x)} {int(y)}", timeout=20)
        return {"serial": adb.serial, "x": int(x), "y": int(y), "output": output}

    def ui_text(self, text: str) -> Dict[str, object]:
        adb = self._ensure_device()
        encoded = str(text).replace(" ", "%s")
        output = adb.shell(f"input text {shlex.quote(encoded)}", timeout=30)
        return {"serial": adb.serial, "text": text, "output": output}

    def ui_swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> Dict[str, object]:
        adb = self._ensure_device()
        output = adb.shell(
            f"input swipe {int(x1)} {int(y1)} {int(x2)} {int(y2)} {max(1, int(duration_ms))}",
            timeout=30,
        )
        return {"serial": adb.serial, "output": output}

    def screen_capture(self) -> Dict[str, object]:
        adb = self._ensure_device()
        work = os.path.join(self.analysis_dir, "screenshots")
        os.makedirs(work, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        path = os.path.join(work, f"screen-{stamp}.png")
        command = [self.adb_path]
        if adb.serial:
            command.extend(["-s", adb.serial])
        command.extend(["exec-out", "screencap", "-p"])
        try:
            proc = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
                creationflags=_CREATE_NO_WINDOW,
            )
        except Exception as exc:
            raise AutomationError(f"截图失败: {exc}") from exc
        data = proc.stdout or b""
        if proc.returncode != 0 or not data.startswith(b"\x89PNG"):
            raise AutomationError(
                "截图失败: " + proc.stderr.decode("utf-8", errors="replace").strip()
            )
        with open(path, "wb") as handle:
            handle.write(data)
        return {"serial": adb.serial, "path": os.path.abspath(path), "bytes": len(data)}

    def screenshot_base64(self) -> Dict[str, object]:
        info = self.screen_capture()
        with open(str(info["path"]), "rb") as handle:
            encoded = base64.b64encode(handle.read()).decode("ascii")
        return {"path": info["path"], "bytes": info["bytes"], "data": encoded}

    # ── lifecycle ─────────────────────────────────────────────────────

    def close(self) -> None:
        self.stop_logcat()
        try:
            self.frida.stop()
        except Exception:
            pass
        self.serial = ""
