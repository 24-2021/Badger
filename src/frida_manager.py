"""Frida session management for Badger.

The GUI calls these methods from short-lived worker threads.  A single
manager keeps the device/session/script handles so hooks can be injected
and unloaded later without re-attaching.
"""
from __future__ import annotations

import hashlib
import os
import re
import threading
from typing import Callable, Dict, List, Optional, Sequence, Tuple

_PAYLOAD_LIMIT = 64 * 1024
_MAX_DEX_DUMP = 64 * 1024 * 1024
_SAFE_DEX_NAME = re.compile(r"[^A-Za-z0-9_.-]+")


class FridaError(RuntimeError):
    pass


def friendly_frida_error(exc: Exception) -> str:
    name = type(exc).__name__
    text = str(exc).strip()
    hints = {
        "ServerNotRunningError": "frida-server 未运行或无法连接。GUI 会自动部署；仍失败请检查设备 root、frida 版本一致性和端口占用。",
        "ProcessNotFoundError": "目标进程不存在：应用可能未启动，或包名错误。",
        "PermissionDeniedError": "Frida 附加被拒绝：请确认设备已 root / 已授权，或目标应用存在反调试。",
        "InvalidOperationError": "Frida 当前状态不允许该操作。",
        "TransportError": "无法连接 frida-server：检查 USB、端口和 frida-server 版本。",
        "TimedOutError": "Frida 操作超时：目标进程可能无响应或启用了反调试；请确认 frida-server 正常。",
        "ExecutableNotFoundError": "设备上找不到该可执行文件。",
    }
    hint = hints.get(name)
    if hint:
        return f"{hint} ({name}: {text})" if text else hint
    return f"{name}: {text}" if text else name


def normalize_message(message: dict, script_name: str, data: Optional[bytes] = None) -> dict:
    """Convert a Frida script message into the event shape used by the GUI."""
    msg_type = message.get("type", "")
    if msg_type == "send":
        payload = message.get("payload")
        if isinstance(payload, dict):
            kind = str(payload.get("type", "log"))
            event = dict(payload)
            event["kind"] = kind
            event["script"] = script_name
            return event
        return {
            "kind": "log",
            "level": "info",
            "tag": script_name,
            "msg": str(payload),
            "script": script_name,
        }
    if msg_type == "log":
        return {
            "kind": "log",
            "level": str(message.get("level", "info")),
            "tag": script_name,
            "msg": str(message.get("payload", "")),
            "script": script_name,
        }
    if msg_type == "error":
        stack = message.get("stack") or message.get("description") or ""
        text = str(message.get("description", "script error"))
        if stack and stack != text:
            text = f"{text}\n{stack}"
        return {
            "kind": "log",
            "level": "error",
            "tag": script_name,
            "msg": text,
            "script": script_name,
        }
    return {
        "kind": "log",
        "level": "debug",
        "tag": script_name,
        "msg": str(message),
        "script": script_name,
    }


class FridaManager:
    def __init__(self, on_event: Callable[[dict], None], dump_dir: str = ""):
        self._on_event = on_event
        self._lock = threading.RLock()
        self._frida = None
        self.device = None
        self.session = None
        self.package = ""
        self.pid: Optional[int] = None
        self.mode = ""
        # Runtime DEX dumps are written here by the host, never by the target
        # process: packed apps frequently make their sandbox read-only for the
        # shell, and SELinux would otherwise reject the write.
        self.dump_dir = dump_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "analysis",
            "dex_dump",
        )
        self._scripts: Dict[str, object] = {}
        self._sources: Dict[str, str] = {}
        self._merged_script = None
        self._closing = False

    # ── infrastructure ────────────────────────────────────────────────

    def _module(self):
        if self._frida is None:
            try:
                import frida  # type: ignore
            except ImportError as exc:
                raise FridaError("未安装 frida Python 包。请执行: pip install frida") from exc
            self._frida = frida
        return self._frida

    def _emit(self, event: dict) -> None:
        try:
            self._on_event(event)
        except Exception:
            pass

    def _log(self, level: str, msg: str, tag: str = "Frida") -> None:
        self._emit({"kind": "log", "level": level, "tag": tag, "msg": msg})

    @property
    def attached(self) -> bool:
        with self._lock:
            return self.session is not None

    def connect(self, serial: str = "") -> object:
        """Connect to the frida-server on the selected USB device."""
        frida = self._module()
        with self._lock:
            devices: List[object] = []
            try:
                devices = list(frida.get_device_manager().enumerate_devices())
            except Exception:
                devices = []
            chosen = None
            if serial:
                for device in devices:
                    if getattr(device, "id", "") == serial:
                        chosen = device
                        break
                if chosen is None:
                    try:
                        chosen = frida.get_device_manager().get_device(serial, timeout=5)
                    except Exception:
                        chosen = None
            if chosen is None:
                for device in devices:
                    if getattr(device, "type", "") == "usb":
                        chosen = device
                        break
            if chosen is None:
                try:
                    chosen = frida.get_usb_device(timeout=5)
                except Exception as exc:
                    raise FridaError(friendly_frida_error(exc))
            try:
                # Touching the server early gives a useful error instead of
                # failing later during attach.
                chosen.enumerate_applications()
            except Exception as exc:
                raise FridaError(friendly_frida_error(exc))
            self.device = chosen
            self._emit(
                {
                    "kind": "frida_connected",
                    "device_id": getattr(chosen, "id", ""),
                    "name": getattr(chosen, "name", ""),
                }
            )
            self._log("info", f"已连接 Frida 设备: {getattr(chosen, 'name', '') or getattr(chosen, 'id', '')}")
            return chosen

    def disconnect(self) -> None:
        with self._lock:
            self.device = None
            self.session = None
            self.pid = None
            self.package = ""
            self.mode = ""
            self._scripts.clear()
            self._sources.clear()
            self._merged_script = None

    # ── session lifecycle ─────────────────────────────────────────────

    def start(
        self,
        package: str,
        spawn: bool,
        scripts: Sequence[Tuple[str, str]] = (),
        serial: str = "",
    ) -> dict:
        """Spawn or attach to `package`, load scripts, then resume (if spawning)."""
        with self._lock:
            if self.session is not None:
                raise FridaError("已有调试会话，请先停止。")
            self._closing = False
            if self.device is None or (
                serial and getattr(self.device, "id", "") != serial
            ):
                self.connect(serial)
            assert self.device is not None
            spawned = False
            pid: Optional[int] = None
            session = None
            try:
                if spawn:
                    pid = self.device.spawn([package])
                    spawned = True
                    session = self.device.attach(pid)
                else:
                    # MuMu/部分模拟器把进程名上报为应用标签（如“高德地图”），
                    # 用包名 attach/get_process 会找不到进程；先按包名解析，
                    # 再从已安装应用表用 identifier 取 PID。
                    try:
                        process = self.device.get_process(package)
                        pid = process.pid
                    except Exception as exc:
                        if type(exc).__name__ != "ProcessNotFoundError":
                            raise
                        pid = None
                        for app in self.device.enumerate_applications():
                            if app.identifier == package and getattr(app, "pid", 0):
                                pid = app.pid
                                break
                        if pid is None:
                            raise
                    session = self.device.attach(pid)
                self.session = session
                self.package = package
                self.pid = pid
                self.mode = "spawn" if spawn else "attach"
                session.on("detached", self._on_detached)
                loaded: List[str] = []
                failures: List[str] = []
                pairs = list(scripts)
                if len(pairs) > 1:
                    # Frida 16.x on Android 15: several independent scripts
                    # that each call Java.perform overflow the Java bridge
                    # stack.  This happens on attach too, not just before
                    # resume(), so always use one runtime for multiple hooks.
                    try:
                        self._load_merged_locked(pairs)
                        loaded.extend(name for name, _ in pairs)
                    except Exception as exc:
                        failures.append(f"合并脚本: {friendly_frida_error(exc)}")
                else:
                    for name, source in pairs:
                        try:
                            self._load_script_locked(source, name)
                            loaded.append(name)
                        except Exception as exc:
                            failures.append(f"{name}: {friendly_frida_error(exc)}")
                if spawned and pid is not None:
                    self.device.resume(pid)
                    spawned = False
                for name in loaded:
                    self._emit({"kind": "script_loaded", "script": name})
                for failure in failures:
                    self._log("error", f"脚本加载失败 {failure}", "Hook")
                return {
                    "pid": pid,
                    "package": package,
                    "mode": self.mode,
                    "loaded": loaded,
                    "failures": failures,
                }
            except Exception as exc:
                if spawned and pid is not None:
                    try:
                        self.device.resume(pid)  # type: ignore[union-attr]
                    except Exception:
                        pass
                self._teardown_locked()
                message = friendly_frida_error(exc)
                if not spawn and type(exc).__name__ == "TimedOutError":
                    message += " Attach 超时通常是目标应用阻止 ptrace；请改用 Spawn 模式（会重启目标应用）。"
                raise FridaError(message)
            finally:
                if spawned and pid is not None:
                    try:
                        self.device.resume(pid)  # type: ignore[union-attr]
                    except Exception:
                        pass

    def _on_detached(self, *args) -> None:
        if self._closing:
            return
        with self._lock:
            if self._closing:
                return
            self.session = None
            self.pid = None
            self.package = ""
            self.mode = ""
            self._scripts.clear()
            self._sources.clear()
            self._merged_script = None
        self._emit({"kind": "detached", "reason": str(args[0]) if args else ""})
        self._log("warning", "Frida 会话已断开", "Frida")

    def stop(self) -> None:
        with self._lock:
            self._closing = True
            self._teardown_locked()
            self._closing = False

    def _teardown_locked(self) -> None:
        seen = set()
        for name in list(self._scripts):
            script = self._scripts.pop(name)
            if id(script) in seen:
                continue
            seen.add(id(script))
            try:
                script.unload()  # type: ignore[attr-defined]
            except Exception:
                pass
        self._sources.clear()
        self._merged_script = None
        if self.session is not None:
            try:
                self.session.detach()  # type: ignore[attr-defined]
            except Exception:
                pass
        self.session = None
        self.pid = None
        self.package = ""
        self.mode = ""

    # ── scripts ───────────────────────────────────────────────────────

    def _load_script_locked(self, source: str, name: str) -> None:
        if self.session is None:
            raise FridaError("尚未附加到目标应用。")
        if self._merged_script is not None or self._scripts:
            # Keep the single-runtime invariant: adding a hook rebuilds the
            # merged script instead of creating a second Frida script.  Two
            # independent Java.perform runtimes can overflow the Java bridge
            # and kill the target on Android 15.
            self._sources[name] = source
            self._rebuild_merged_locked()
            return
        old = self._scripts.pop(name, None)
        if old is not None:
            try:
                old.unload()  # type: ignore[attr-defined]
            except Exception:
                pass
        script = self.session.create_script(source, name=name)  # type: ignore[attr-defined]
        script.on("message", lambda message, data, n=name: self._on_message(n, message, data))
        script.load()
        self._scripts[name] = script
        self._sources[name] = source

    def _load_merged_locked(self, scripts: Sequence[Tuple[str, str]]) -> None:
        if self.session is None:
            raise FridaError("尚未附加到目标应用。")
        self._sources = dict(scripts)
        self._rebuild_merged_locked()

    def _rebuild_merged_locked(self) -> None:
        """(Re)build the one script that hosts every active hook."""
        if self.session is None:
            raise FridaError("尚未附加到目标应用。")
        old = self._merged_script
        self._merged_script = None
        seen = set()
        existing = list(self._scripts.values())
        if old is not None:
            existing.append(old)
        for script in existing:
            if id(script) in seen:
                continue
            seen.add(id(script))
            try:
                script.unload()  # type: ignore[attr-defined]
            except Exception:
                pass
        self._scripts.clear()
        if not self._sources:
            return
        merged = "\n".join(
            "(function(){\n" + source + "\n})();" for source in self._sources.values()
        )
        script = self.session.create_script(merged, name="badger-hooks")  # type: ignore[attr-defined]
        script.on("message", lambda message, data: self._on_message("badger-hooks", message, data))
        try:
            script.load()
        except Exception:
            self._scripts.clear()
            raise
        self._merged_script = script
        for name in self._sources:
            self._scripts[name] = script

    def load_script(self, name: str, source: str) -> None:
        with self._lock:
            self._load_script_locked(source, name)
        self._emit({"kind": "script_loaded", "script": name})
        self._log("info", f"已注入脚本: {name}", "Hook")

    def unload_script(self, name: str) -> None:
        with self._lock:
            if self._merged_script is not None and name in self._sources:
                del self._sources[name]
                self._rebuild_merged_locked()
            else:
                script = self._scripts.pop(name, None)
                if script is None:
                    return
                self._sources.pop(name, None)
                try:
                    script.unload()  # type: ignore[attr-defined]
                except Exception:
                    pass
        self._emit({"kind": "script_unloaded", "script": name})
        self._log("info", f"已卸载脚本: {name}", "Hook")

    def unload_all(self) -> None:
        with self._lock:
            names = list(self._scripts)
        for name in names:
            self.unload_script(name)

    @property
    def loaded_scripts(self) -> List[str]:
        with self._lock:
            return sorted(self._scripts)

    def _on_message(self, script_name: str, message: dict, data: Optional[bytes]) -> None:
        event = normalize_message(message, script_name, data)
        if event.get("kind") == "dex_dump":
            event = self._save_dex_dump(event, data)
        if event.get("detail") and len(str(event["detail"])) > _PAYLOAD_LIMIT:
            event["detail"] = str(event["detail"])[:_PAYLOAD_LIMIT] + "\n...[truncated]"
        if event.get("msg") and len(str(event["msg"])) > _PAYLOAD_LIMIT:
            event["msg"] = str(event["msg"])[:_PAYLOAD_LIMIT] + "\n...[truncated]"
        self._emit(event)

    def _save_dex_dump(self, event: dict, data: Optional[bytes]) -> dict:
        """Persist a binary DEX message without trusting the script's filename."""
        event = dict(event)
        if data is None:
            event["error"] = "脱壳消息缺少二进制数据"
            return event
        try:
            raw = bytes(data)
        except (TypeError, ValueError) as exc:
            event["error"] = f"非法脱壳数据: {exc}"
            return event
        if len(raw) > _MAX_DEX_DUMP:
            event["error"] = (
                f"DEX 超过 {_MAX_DEX_DUMP // 1024 // 1024} MB，已拒绝保存"
            )
            return event
        if len(raw) < 0x70 or not raw.startswith(b"dex\n"):
            event["error"] = "不是有效 DEX 文件，已拒绝保存"
            return event
        try:
            os.makedirs(self.dump_dir, exist_ok=True)
        except OSError as exc:
            event["error"] = f"无法创建脱壳目录: {exc}"
            return event

        base = os.path.basename(str(event.get("name", "dex_dump.dex")).replace("\\", "/"))
        base = _SAFE_DEX_NAME.sub("_", base).strip("._") or "dex_dump.dex"
        if not base.lower().endswith(".dex"):
            base += ".dex"
        digest = hashlib.sha256(raw).hexdigest()
        path = os.path.join(self.dump_dir, base)
        if os.path.exists(path):
            try:
                with open(path, "rb") as handle:
                    existing = handle.read()
            except OSError:
                existing = b""
            if existing == raw:
                event.update(
                    path=os.path.abspath(path),
                    size=len(raw),
                    sha256=digest,
                    duplicate=True,
                )
                return event
            stem, ext = os.path.splitext(base)
            path = os.path.join(self.dump_dir, f"{stem}_{digest[:8]}{ext}")
            counter = 2
            while os.path.exists(path):
                path = os.path.join(
                    self.dump_dir, f"{stem}_{digest[:8]}_{counter}{ext}"
                )
                counter += 1

        temporary = f"{path}.{os.getpid()}.part"
        try:
            with open(temporary, "wb") as handle:
                handle.write(raw)
            os.replace(temporary, path)
        except OSError as exc:
            try:
                os.remove(temporary)
            except OSError:
                pass
            event["error"] = f"写入脱壳 DEX 失败: {exc}"
            return event
        event.update(
            path=os.path.abspath(path),
            size=len(raw),
            sha256=digest,
            saved=True,
        )
        return event

    def list_applications(self) -> List[dict]:
        with self._lock:
            if self.device is None:
                raise FridaError("尚未连接 Frida 设备。")
            try:
                apps = self.device.enumerate_applications()  # type: ignore[attr-defined]
            except Exception as exc:
                raise FridaError(friendly_frida_error(exc))
            return [
                {
                    "identifier": getattr(app, "identifier", ""),
                    "name": getattr(app, "name", ""),
                    "pid": getattr(app, "pid", 0),
                }
                for app in apps
            ]

    def current_process(self) -> dict:
        with self._lock:
            return {
                "package": self.package,
                "pid": self.pid,
                "mode": self.mode,
                "scripts": sorted(self._scripts),
            }
