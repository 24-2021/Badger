"""MuMu Player integration through ``mumu-cli``.

MuMu 15 allocates the guest ADB port dynamically (for example 16384) and
also exposes a legacy forwarded port such as 7555.  Hard-coding 7555 is
therefore not reliable.  ``mumu-cli info --vmindex all`` is the source of
truth for the instance state and the real ``adb_host_ip:adb_port``.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from typing import Dict, List, Optional

from src.adb import Adb, AdbError, Device

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
MUMU_CLI_CANDIDATES = (
    r"C:\Program Files\Netease\MuMu\nx_main\mumu-cli.exe",
    r"C:\Program Files (x86)\Netease\MuMu\nx_main\mumu-cli.exe",
    r"C:\Program Files\Netease\MuMuPlayer-12.0\nx_main\mumu-cli.exe",
    r"C:\Program Files (x86)\Netease\MuMuPlayer-12.0\nx_main\mumu-cli.exe",
)


class MumuError(RuntimeError):
    """Raised when MuMu is missing or a control command fails."""


def find_mumu_cli(explicit: str = "") -> str:
    """Return the MuMu CLI path, or an empty string when not installed."""
    candidates: List[str] = []
    if explicit:
        candidates.append(os.path.expandvars(os.path.expanduser(explicit.strip())))
    env = os.environ.get("MUMU_CLI", "").strip()
    if env:
        candidates.append(env)
    for root_env in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        root = os.environ.get(root_env, "")
        if not root:
            continue
        candidates.extend(
            [
                os.path.join(root, "Netease", "MuMu", "nx_main", "mumu-cli.exe"),
                os.path.join(root, "Netease", "MuMuPlayer-12.0", "nx_main", "mumu-cli.exe"),
                os.path.join(root, "Programs", "MuMu", "nx_main", "mumu-cli.exe"),
            ]
        )
    candidates.extend(MUMU_CLI_CANDIDATES)
    which = shutil.which("mumu-cli")
    if which:
        candidates.append(which)
    for path in candidates:
        if path and os.path.isfile(path):
            return os.path.abspath(path)
    return ""


def _run(cli: str, args: List[str], timeout: int = 20) -> str:
    # MuMu's CLI is itself a Qt application.  Qt environment inherited from
    # this process (for example QT_QPA_PLATFORM=offscreen during tests) makes
    # it abort with 0xC0000409, so give it a clean Qt environment.
    env = os.environ.copy()
    for key in ("QT_QPA_PLATFORM", "QT_QPA_PLATFORM_PLUGIN_PATH", "QT_PLUGIN_PATH"):
        env.pop(key, None)
    try:
        proc = subprocess.run(
            [cli, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            env=env,
            creationflags=_CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        raise MumuError(f"mumu-cli {' '.join(args)} 超时（{timeout}s）")
    except OSError as exc:
        raise MumuError(f"mumu-cli 启动失败: {exc}")
    text = proc.stdout.decode("utf-8", errors="replace") if proc.stdout else ""
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except ValueError:
            payload = None
        if isinstance(payload, dict) and int(payload.get("errcode", 0)) != 0:
            raise MumuError(str(payload.get("errmsg") or stripped))
    if proc.returncode != 0:
        raise MumuError(stripped or f"mumu-cli 退出码 {proc.returncode}")
    return text


def list_instances(cli: str, timeout: int = 20) -> List[Dict[str, object]]:
    """Parse ``mumu-cli info --vmindex all`` into normalized instances."""
    text = _run(cli, ["info", "--vmindex", "all"], timeout=timeout)
    try:
        payload = json.loads(text)
    except ValueError:
        raise MumuError("mumu-cli info 返回的不是 JSON")
    if not isinstance(payload, dict):
        raise MumuError("mumu-cli info 返回结构无效")
    if int(payload.get("errcode", 0)) != 0:
        raise MumuError(str(payload.get("errmsg") or "mumu-cli info 失败"))
    instances: List[Dict[str, object]] = []
    for key, raw in payload.items():
        if not isinstance(raw, dict):
            continue
        host = str(raw.get("adb_host_ip") or "127.0.0.1")
        try:
            port = int(raw.get("adb_port") or 0)
        except (TypeError, ValueError):
            port = 0
        if port <= 0:
            continue
        index = str(raw.get("index", key))
        instances.append(
            {
                "index": index,
                "name": str(raw.get("name") or f"MuMu {index}"),
                "address": f"{host}:{port}",
                "adb_host_ip": host,
                "adb_port": port,
                "android_version": str(raw.get("android_version") or ""),
                "is_android_started": bool(raw.get("is_android_started")),
                "is_process_started": bool(raw.get("is_process_started")),
                "player_state": str(raw.get("player_state") or ""),
            }
        )
    instances.sort(key=lambda item: (str(item["index"]) != "0", str(item["index"])))
    return instances


def launch_instance(
    cli: str,
    index: str = "0",
    package: str = "",
    timeout: int = 90,
    poll_interval: float = 2.0,
) -> Dict[str, object]:
    """Launch a MuMu player and wait until its Android guest is ready."""
    args = ["control", "--vmindex", str(index), "launch"]
    if package:
        args.extend(["--package", package])
    _run(cli, args, timeout=30)
    deadline = time.time() + max(1, timeout)
    last: Optional[Dict[str, object]] = None
    while time.time() < deadline:
        try:
            instances = list_instances(cli, timeout=15)
        except MumuError:
            instances = []
        last = next((item for item in instances if str(item["index"]) == str(index)), None)
        if last and last.get("is_android_started"):
            return last
        time.sleep(poll_interval)
    if last is not None:
        raise MumuError(
            f"MuMu 实例 {index} 已启动但 Android 未就绪（{last.get('player_state') or 'unknown'}）"
        )
    raise MumuError(f"等待 MuMu 实例 {index} 启动超时（{timeout}s）")


def connect_instance(adb_path: str, instance: Dict[str, object], timeout: int = 25) -> Dict[str, object]:
    """Connect ADB to the exact dynamic port reported by MuMu and verify it."""
    address = str(instance.get("address") or "")
    if not address:
        raise MumuError("MuMu 未报告 adb_host_ip:adb_port")
    adb = Adb(adb_path, "")
    try:
        output = adb.run("connect", address, timeout=15).strip()
    except AdbError as exc:
        raise MumuError(str(exc))
    deadline = time.time() + max(1, timeout)
    device: Optional[Device] = None
    while time.time() < deadline:
        try:
            devices = adb.devices()
        except AdbError:
            devices = []
        device = next((item for item in devices if item.serial == address), None)
        if device is not None and device.online:
            return {"address": address, "output": output, "device": device}
        time.sleep(1)
    state = device.state if device is not None else "missing"
    raise MumuError(f"adb connect {address} 后设备状态为 {state}，不是 device")


def prepare_instance(
    cli: str,
    adb_path: str,
    timeout: int = 90,
    package: str = "",
) -> Dict[str, object]:
    """Launch if needed, connect, and return the ready instance + device."""
    instances = list_instances(cli)
    started = [item for item in instances if item.get("is_android_started")]
    if started:
        instance = started[0]
        launched = False
    else:
        index = str(instances[0]["index"]) if instances else "0"
        instance = launch_instance(cli, index=index, package=package, timeout=timeout)
        launched = True
    connection = connect_instance(adb_path, instance)
    return {
        "instance": instance,
        "launched": launched,
        "address": connection["address"],
        "output": connection["output"],
        "device": connection["device"],
    }
