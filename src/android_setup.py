"""Install a project-local Android SDK, emulator and AVD for Badger.

The download is intentionally kept inside ``android-sdk/`` and the AVD inside
``android-avd/``.  In a source checkout both live in the repository root; in a
frozen build (Windows ``Badger.exe`` or a macOS ``Badger.app``) they live
beside the executable or under ``~/Library/Application Support/Badger``, so the
same code path installs a working emulator on every platform, including
source-less builds.  ``src.emulator`` reads the very same directories.

Examples::

    python -m src.android_setup --check
    python scripts/setup_android.py
    python scripts/setup_android.py --no-avd --api 34
    python scripts/setup_android.py --proxy http://127.0.0.1:7897
"""
from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .app_paths import APP_DIR, android_setup_hint

PROJECT = Path(APP_DIR)
DEFAULT_SDK = PROJECT / "android-sdk"
DEFAULT_AVD = PROJECT / "android-avd"
CMDLINE_VERSION = "11076708"
DEFAULT_API = 34

OFFICIAL_SDK_BASE = "https://dl.google.com/android/repository/"
CHINA_SDK_BASE = "https://mirrors.cloud.tencent.com/AndroidSDK/"
TUNA_JDK_BASE = "https://mirrors.tuna.tsinghua.edu.cn/Adoptium/17/jdk/"
JDK_MIRROR_VERSION = "17.0.21.1_2"
REGION_ENDPOINTS = (
    "https://ipinfo.io/country",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://ifconfig.co/country-iso",
    "https://ipapi.co/country/",
)


@dataclass(frozen=True)
class DownloadSource:
    label: str
    base_url: str
    mirror: bool = False


OFFICIAL_SOURCE = DownloadSource("官方源（Google/Adoptium）", OFFICIAL_SDK_BASE)
CHINA_SOURCE = DownloadSource(
    "国内镜像（腾讯云 AndroidSDK / 清华 TUNA）",
    CHINA_SDK_BASE,
    mirror=True,
)


_LOG_SINK: Optional[Callable[[str], None]] = None


def set_log_sink(sink: Optional[Callable[[str], None]]) -> None:
    """Route progress output to ``sink`` (the GUI log) instead of stdout.

    A windowed build has no console to print to, so the GUI installs a sink
    that forwards every line to its log view.  ``None`` restores stdout.
    """
    global _LOG_SINK
    _LOG_SINK = sink


def log(message: str) -> None:
    sink = _LOG_SINK
    if sink is not None:
        sink(message)
        return
    print(message, flush=True)


def _fetch_text(url: str, *, proxy: str = "", timeout: float = 4.0) -> str:
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, headers={"User-Agent": "badger-setup/1.1"})
    with opener.open(request, timeout=timeout) as response:
        return response.read(512).decode("utf-8", "replace")


def _parse_region(text: str) -> str:
    text = (text or "").strip()
    match = re.search(r"(?im)^\s*loc=([A-Za-z]{2})\s*$", text)
    if not match:
        match = re.match(r"^([A-Za-z]{2})$", text)
    if not match:
        match = re.search(r'"country"\s*:\s*"([A-Za-z]{2})"', text)
    return match.group(1).upper() if match else ""


def detect_region(proxy: str = "", timeout: float = 4.0) -> str:
    """Return the public egress ISO country code, or an empty string."""
    for url in REGION_ENDPOINTS:
        try:
            region = _parse_region(_fetch_text(url, proxy=proxy, timeout=timeout))
        except Exception:
            continue
        if region:
            return region
    return ""


def resolve_region(value: str, proxy: str = "") -> str:
    region = (value or "auto").strip().upper()
    if region in ("", "AUTO"):
        return detect_region(proxy)
    if not re.fullmatch(r"[A-Z]{2}", region):
        raise SystemExit(f"无效地区代码: {value}（使用 auto 或 ISO 3166-1 两字母代码）")
    return region


def source_for_region(region: str = "") -> DownloadSource:
    return CHINA_SOURCE if (region or "").strip().upper() == "CN" else OFFICIAL_SOURCE


def sdkmanager_bases(region: str = "") -> List[str]:
    """SDK_TEST_BASE_URL values to try, mirror first then official."""
    source = source_for_region(region)
    if source.mirror:
        return [source.base_url, ""]
    return [""]


def run(
    command: List[str],
    *,
    env: Optional[Dict[str, str]] = None,
    input_text: Optional[str] = None,
    timeout: int = 1800,
    dry_run: bool = False,
) -> int:
    printable = " ".join(str(part) for part in command)
    log(f"+ {printable}")
    if dry_run:
        return 0
    try:
        completed = subprocess.run(
            command,
            cwd=str(PROJECT),
            env=env,
            input=input_text,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise SystemExit(f"命令不存在: {command[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise SystemExit(f"命令超时 ({timeout}s): {printable}") from exc
    if completed.returncode != 0:
        raise SystemExit(f"命令失败，退出码 {completed.returncode}: {printable}")
    return completed.returncode


def tool_command(path: Path, args: List[str]) -> List[str]:
    """Run .bat/.cmd tools through cmd.exe on Windows."""
    if os.name == "nt" and path.suffix.lower() in (".bat", ".cmd"):
        return ["cmd.exe", "/d", "/c", str(path)] + args
    return [str(path)] + args


def _archive_is_valid(path: Path) -> bool:
    return zipfile.is_zipfile(path) or tarfile.is_tarfile(path)


def download(
    url: str,
    destination: Path,
    *,
    proxy: str = "",
    force: bool = False,
    dry_run: bool = False,
) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_file() and destination.stat().st_size > 0 and not force:
        if _archive_is_valid(destination):
            log(f"已存在，跳过下载: {destination}")
            return destination
        log(f"已有归档损坏，重新下载: {destination}")
        destination.unlink(missing_ok=True)
    if dry_run:
        log(f"将下载: {url} -> {destination}")
        return destination
    partial = destination.with_name(destination.name + ".part")
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, headers={"User-Agent": "badger-setup/1.1"})
    last_error: Optional[BaseException] = None
    for attempt in range(1, 4):
        try:
            log(f"下载 [{attempt}/3] {url}")
            with opener.open(request, timeout=90) as response, partial.open("wb") as handle:
                total = int(response.headers.get("Content-Length") or 0)
                received = 0
                started = time.time()
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    handle.write(chunk)
                    received += len(chunk)
                    if total:
                        percent = received * 100 / total
                        speed = received / max(1.0, time.time() - started) / 1024 / 1024
                        print(
                            f"\r  {percent:5.1f}%  {received / 1024 / 1024:7.1f}/"
                            f"{total / 1024 / 1024:.1f} MiB  {speed:5.1f} MiB/s",
                            end="",
                            flush=True,
                        )
                print("", flush=True)
            if total and received != total:
                raise OSError(f"下载不完整: {received}/{total} bytes")
            if not _archive_is_valid(partial):
                raise OSError("下载的归档校验失败")
            os.replace(partial, destination)
            return destination
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last_error = exc
            partial.unlink(missing_ok=True)
            if attempt < 3:
                time.sleep(2 * attempt)
    raise SystemExit(f"下载失败: {url} ({last_error})")


def _check_archive_member(target: Path, name: str) -> None:
    root = target.resolve()
    destination = (target / name).resolve()
    try:
        inside = os.path.commonpath([str(root), str(destination)]) == str(root)
    except ValueError:
        inside = False
    if not inside:
        raise SystemExit(f"归档包含越界路径，已拒绝解压: {name}")


# Zip-bomb guard: the largest legitimate archive here is a JDK/SDK tool bundle.
MAX_EXTRACT_BYTES = 3 * 1024 * 1024 * 1024


def _check_extract_size(total: int, archive: Path) -> None:
    if total > MAX_EXTRACT_BYTES:
        raise SystemExit(f"归档解压后过大 ({total // 1024 // 1024} MiB)，已拒绝解压: {archive.name}")


def extract_archive(archive: Path, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as bundle:
            infos = bundle.infolist()
            for member in infos:
                _check_archive_member(target, member.filename)
            _check_extract_size(sum(item.file_size for item in infos), archive)
            bundle.extractall(target)
    elif tarfile.is_tarfile(archive):
        with tarfile.open(archive) as bundle:
            members = bundle.getmembers()
            for member in members:
                _check_archive_member(target, member.name)
                if member.issym():
                    link = target / os.path.dirname(member.name) / member.linkname
                    _check_archive_member(target, os.path.relpath(link, target))
                elif member.islnk():
                    _check_archive_member(target, member.linkname)
                elif member.isdev():
                    raise SystemExit(f"归档包含设备文件，已拒绝解压: {member.name}")
            _check_extract_size(sum(item.size for item in members if item.isfile()), archive)
            if hasattr(tarfile, "data_filter"):
                try:
                    bundle.extractall(target, filter="data")
                except tarfile.FilterError as exc:
                    raise SystemExit(f"归档包含不安全条目，已拒绝解压: {exc}") from exc
            else:  # older Python: members were validated above
                bundle.extractall(target)
    else:
        raise SystemExit(f"无法识别压缩格式: {archive}")
    if os.name != "nt":
        for root, _dirs, files in os.walk(target):
            for name in files:
                if name in ("sdkmanager", "avdmanager", "emulator", "adb", "fastboot"):
                    os.chmod(os.path.join(root, name), 0o755)


def child_with_file(root: Path, filename: str) -> Optional[Path]:
    for path in root.rglob(filename):
        if path.is_file():
            return path
    return None


def java_major(java: Path) -> int:
    try:
        completed = subprocess.run(
            [str(java), "-version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 0
    match = re.search(r'version\s+"(?:1\.)?(\d+)', completed.stdout or "")
    return int(match.group(1)) if match else 0


def java_binary(java_home: Path) -> Path:
    return java_home / "bin" / ("java.exe" if os.name == "nt" else "java")


def find_existing_java() -> Tuple[Path, int]:
    java_home = os.environ.get("JAVA_HOME", "")
    if java_home:
        candidate = java_binary(Path(java_home))
        if candidate.is_file():
            return Path(java_home), java_major(candidate)
    found = shutil.which("java")
    if found:
        home = Path(found).resolve().parent.parent
        return home, java_major(Path(found))
    return Path(), 0


def _jdk_platform() -> Tuple[str, str]:
    system = platform.system().lower()
    os_name = "windows" if system == "windows" else ("mac" if system == "darwin" else "linux")
    machine = platform.machine().lower()
    arch = "aarch64" if machine in ("arm64", "aarch64") else "x64"
    return os_name, arch


def adoptium_url(region: str = "") -> str:
    os_name, arch = _jdk_platform()
    if source_for_region(region).mirror:
        suffix = "zip" if os_name == "windows" else "tar.gz"
        return (
            f"{TUNA_JDK_BASE}{arch}/{os_name}/"
            f"OpenJDK17U-jdk_{arch}_{os_name}_hotspot_{JDK_MIRROR_VERSION}.{suffix}"
        )
    return f"https://api.adoptium.net/v3/binary/latest/17/ga/{os_name}/{arch}/jdk/hotspot/normal/eclipse"


def ensure_java(sdk_root: Path, *, proxy: str, dry_run: bool, region: str = "") -> Path:
    local_home = sdk_root / "jdk"
    local_java = java_binary(local_home)
    if local_java.is_file():
        version = java_major(local_java)
        if version >= 17:
            log(f"使用项目 JDK: {local_home} (Java {version})")
            return local_home

    existing_home, existing_version = find_existing_java()
    if existing_version >= 17:
        log(f"使用系统 Java {existing_version}: {existing_home}")
        return existing_home

    if existing_home:
        log(f"系统 Java {existing_version} 低于 17，下载便携 JDK 17 到项目内")
    else:
        log("未找到 Java，下载便携 JDK 17 到项目内")

    suffix = ".zip" if os.name == "nt" else ".tar.gz"
    archive = sdk_root / "downloads" / f"temurin17{suffix}"
    urls = [adoptium_url(region)]
    if source_for_region(region).mirror:
        urls.append(adoptium_url(""))
    last_error: Optional[BaseException] = None
    for index, url in enumerate(urls):
        try:
            download(url, archive, proxy=proxy, force=False, dry_run=dry_run)
            if dry_run:
                return local_home
            with tempfile.TemporaryDirectory(prefix="badger-jdk-") as temp:
                extracted = Path(temp)
                extract_archive(archive, extracted)
                java = child_with_file(
                    extracted, "java.exe" if os.name == "nt" else "java"
                )
                if not java:
                    raise SystemExit(f"JDK 解压后未找到 java: {archive}")
                version = java_major(java)
                if version < 17:
                    raise SystemExit(f"JDK 版本低于 17: {archive} (Java {version})")
                root = java.parent.parent
                if local_home.exists():
                    shutil.rmtree(local_home)
                shutil.move(str(root), str(local_home))
            log(f"JDK 就绪: {local_home} (Java {version})")
            return local_home
        except (SystemExit, OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
            last_error = exc
            if index == len(urls) - 1:
                raise
            log(f"JDK 源失败，回退下一个源: {exc}")
            archive.unlink(missing_ok=True)
    raise SystemExit(f"JDK 安装失败: {last_error}")


def cmdline_archive_url(region: str = "") -> str:
    system = platform.system().lower()
    os_name = "win" if system == "windows" else ("mac" if system == "darwin" else "linux")
    base = source_for_region(region).base_url
    return f"{base}commandlinetools-{os_name}-{CMDLINE_VERSION}_latest.zip"


def sdkmanager_path(sdk_root: Path) -> Path:
    return sdk_root / "cmdline-tools" / "latest" / "bin" / (
        "sdkmanager.bat" if os.name == "nt" else "sdkmanager"
    )


def avdmanager_path(sdk_root: Path) -> Path:
    return sdk_root / "cmdline-tools" / "latest" / "bin" / (
        "avdmanager.bat" if os.name == "nt" else "avdmanager"
    )


def ensure_cmdline_tools(
    sdk_root: Path,
    *,
    proxy: str,
    force: bool,
    dry_run: bool,
    region: str = "",
) -> Path:
    manager = sdkmanager_path(sdk_root)
    if manager.is_file() and not force:
        log(f"使用项目 cmdline-tools: {manager}")
        return manager
    archive = sdk_root / "downloads" / "commandlinetools.zip"
    target = sdk_root / "cmdline-tools" / "latest"
    urls = [cmdline_archive_url(region)]
    if source_for_region(region).mirror:
        urls.append(cmdline_archive_url(""))
    last_error: Optional[BaseException] = None
    for index, url in enumerate(urls):
        try:
            download(url, archive, proxy=proxy, force=force, dry_run=dry_run)
            if dry_run:
                return manager
            with tempfile.TemporaryDirectory(prefix="badger-cmdline-") as temp:
                extracted = Path(temp)
                extract_archive(archive, extracted)
                sdkmanager = child_with_file(
                    extracted, "sdkmanager.bat" if os.name == "nt" else "sdkmanager"
                )
                if not sdkmanager:
                    raise SystemExit("cmdline-tools 中未找到 sdkmanager")
                source = sdkmanager.parent.parent
                if target.exists():
                    shutil.rmtree(target)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(source), str(target))
            if not manager.is_file():
                raise SystemExit(f"cmdline-tools 安装后未找到 sdkmanager: {manager}")
            log(f"cmdline-tools 就绪: {manager}")
            return manager
        except (SystemExit, OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
            last_error = exc
            if index == len(urls) - 1:
                raise
            log(f"cmdline-tools 源失败，回退下一个源: {exc}")
            archive.unlink(missing_ok=True)
            shutil.rmtree(target, ignore_errors=True)
    raise SystemExit(f"cmdline-tools 安装失败: {last_error}")


def sdk_env(
    sdk_root: Path,
    java_home: Path,
    avd_home: Path,
    *,
    sdk_base: str = "",
) -> Dict[str, str]:
    env = os.environ.copy()
    env["ANDROID_SDK_ROOT"] = str(sdk_root)
    env["ANDROID_HOME"] = str(sdk_root)
    env["ANDROID_AVD_HOME"] = str(avd_home)
    env["JAVA_HOME"] = str(java_home)
    if sdk_base:
        env["SDK_TEST_BASE_URL"] = sdk_base
    else:
        env.pop("SDK_TEST_BASE_URL", None)
    path_parts = [
        str(java_home / "bin"),
        str(sdk_root / "platform-tools"),
        str(sdk_root / "emulator"),
    ]
    env["PATH"] = os.pathsep.join(path_parts + [env.get("PATH", "")])
    return env


def image_package(api: int) -> str:
    machine = platform.machine().lower()
    system = platform.system().lower()
    abi = "arm64-v8a" if machine in ("arm64", "aarch64") else "x86_64"
    if system == "windows":
        abi = "arm64-v8a" if machine in ("arm64", "aarch64") else "x86_64"
    return f"system-images;android-{api};google_apis;{abi}"


def sdk_root_args(sdk_root: Path) -> List[str]:
    """sdkmanager only accepts the --sdk_root=<path> form, not two arguments."""
    return [f"--sdk_root={sdk_root}"]


def sdk_proxy_args(proxy: str) -> List[str]:
    if not proxy:
        return []
    parsed = urllib.parse.urlparse(proxy)
    if not parsed.hostname:
        return []
    args = ["--proxy=http", f"--proxy_host={parsed.hostname}"]
    if parsed.port:
        args.append(f"--proxy_port={parsed.port}")
    return args


def _run_sdkmanager(
    sdk_root: Path,
    java_home: Path,
    avd_home: Path,
    args: List[str],
    *,
    proxy: str,
    region: str,
    timeout: int,
    input_text: Optional[str] = None,
    dry_run: bool = False,
) -> None:
    manager = sdkmanager_path(sdk_root)
    last_error: Optional[BaseException] = None
    for index, base in enumerate(sdkmanager_bases(region)):
        env = sdk_env(sdk_root, java_home, avd_home, sdk_base=base)
        try:
            run(
                tool_command(
                    manager,
                    sdk_root_args(sdk_root) + sdk_proxy_args(proxy) + args,
                ),
                env=env,
                input_text=input_text,
                timeout=timeout,
                dry_run=dry_run,
            )
            return
        except SystemExit as exc:
            last_error = exc
            if index == len(sdkmanager_bases(region)) - 1:
                raise
            log(f"SDK 下载源失败，回退官方源: {exc}")
    raise SystemExit(f"sdkmanager 执行失败: {last_error}")


def accept_licenses(
    sdk_root: Path,
    java_home: Path,
    avd_home: Path,
    *,
    proxy: str,
    dry_run: bool,
    region: str = "",
) -> None:
    _run_sdkmanager(
        sdk_root,
        java_home,
        avd_home,
        ["--licenses"],
        proxy=proxy,
        region=region,
        input_text="y\n" * 100,
        timeout=600,
        dry_run=dry_run,
    )


def install_packages(
    sdk_root: Path,
    java_home: Path,
    avd_home: Path,
    api: int,
    *,
    proxy: str,
    dry_run: bool,
    region: str = "",
) -> None:
    packages = [
        "platform-tools",
        "emulator",
        f"platforms;android-{api}",
        image_package(api),
    ]
    _run_sdkmanager(
        sdk_root,
        java_home,
        avd_home,
        packages,
        proxy=proxy,
        region=region,
        timeout=3600,
        dry_run=dry_run,
    )


def _avd_problem(avd_home: Path, name: str) -> str:
    ini = avd_home / f"{name}.ini"
    avd_dir = avd_home / f"{name}.avd"
    if not ini.is_file():
        return "缺少 .ini"
    if not avd_dir.is_dir():
        return "缺少 .avd 目录"
    if not (avd_dir / "config.ini").is_file():
        return "缺少 config.ini"
    return ""


def _system_image_dir(sdk_root: Path, api: int) -> Path:
    parts = image_package(api).split(";")
    return sdk_root.joinpath(*parts)


def create_avd(
    sdk_root: Path,
    java_home: Path,
    avd_home: Path,
    name: str,
    api: int,
    *,
    force: bool,
    dry_run: bool,
) -> None:
    avd_home.mkdir(parents=True, exist_ok=True)
    avd_path = avd_home / f"{name}.avd"
    problem = _avd_problem(avd_home, name)
    if not problem and not force:
        log(f"AVD 已存在且完整，跳过创建: {name}")
        return
    if problem and not force:
        log(f"AVD 配置不完整（{problem}），将重新创建: {name}")
        if not dry_run:
            if avd_path.is_dir():
                shutil.rmtree(str(avd_path), ignore_errors=True)
            ini = avd_home / f"{name}.ini"
            if ini.is_file():
                ini.unlink()
    env = sdk_env(sdk_root, java_home, avd_home)
    manager = avdmanager_path(sdk_root)
    base = [
        "create",
        "avd",
        "-n",
        name,
        "-k",
        image_package(api),
        "-p",
        str(avd_path),
        "--force",
    ]
    attempts = [base + ["-d", "pixel_5"], base]
    last_error: Optional[BaseException] = None
    for command in attempts:
        try:
            run(
                tool_command(manager, command),
                env=env,
                input_text="no\n",
                timeout=300,
                dry_run=dry_run,
            )
            if not dry_run:
                problem = _avd_problem(avd_home, name)
                if problem:
                    raise SystemExit(f"avdmanager 返回成功，但 AVD 不完整: {problem}")
            log(f"AVD 就绪: {name} ({avd_home})")
            return
        except SystemExit as exc:
            last_error = exc
            log(str(exc))
    raise SystemExit(f"创建 AVD 失败: {last_error}")


def _relative_path(path: Path, root: Path) -> str:
    try:
        return os.path.relpath(str(path), str(root))
    except ValueError:
        return str(path)


def _write_text(path: Path, text: str, newline: str) -> None:
    with open(str(path), "w", encoding="utf-8", newline=newline) as handle:
        handle.write(text)


def write_env_files(sdk_root: Path, avd_home: Path, java_home: Path) -> None:
    sdk_root.mkdir(parents=True, exist_ok=True)
    avd_rel = _relative_path(avd_home, sdk_root)
    java_rel = _relative_path(java_home, sdk_root)
    avd_bat = avd_rel.replace("/", "\\")
    java_bat = java_rel.replace("/", "\\")
    avd_bat_value = avd_bat if os.path.isabs(avd_bat) else f"%~dp0{avd_bat}"
    java_bat_value = java_bat if os.path.isabs(java_bat) else f"%~dp0{java_bat}"
    java_bin = java_bat_value + "\\bin"
    env_bat = sdk_root / "env.bat"
    _write_text(
        env_bat,
        "@echo off\n"
        'for %%I in ("%~dp0.") do set "ANDROID_SDK_ROOT=%%~fI"\n'
        'set "ANDROID_HOME=%ANDROID_SDK_ROOT%"\n'
        f'for %%I in ("{avd_bat_value}") do set "ANDROID_AVD_HOME=%%~fI"\n'
        f'for %%I in ("{java_bat_value}") do set "JAVA_HOME=%%~fI"\n'
        f'set "PATH={java_bin};%ANDROID_SDK_ROOT%\\platform-tools;'
        '%ANDROID_SDK_ROOT%\\emulator;%PATH%"\n',
        "\r\n",
    )
    avd_sh = avd_rel.replace("\\", "/")
    java_sh = java_rel.replace("\\", "/")
    avd_sh_value = avd_sh if os.path.isabs(avd_sh) else f"$BADGER_SDK_ROOT/{avd_sh}"
    java_sh_value = java_sh if os.path.isabs(java_sh) else f"$BADGER_SDK_ROOT/{java_sh}"
    env_sh = sdk_root / "env.sh"
    _write_text(
        env_sh,
        "#!/usr/bin/env bash\n"
        'BADGER_SDK_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n'
        'export ANDROID_SDK_ROOT="$BADGER_SDK_ROOT"\n'
        'export ANDROID_HOME="$BADGER_SDK_ROOT"\n'
        f'export ANDROID_AVD_HOME="{avd_sh_value}"\n'
        f'export JAVA_HOME="{java_sh_value}"\n'
        'export PATH="$JAVA_HOME/bin:$ANDROID_SDK_ROOT/platform-tools:$ANDROID_SDK_ROOT/emulator:$PATH"\n',
        "\n",
    )
    if os.name != "nt":
        os.chmod(env_sh, 0o755)


def check(
    sdk_root: Path,
    avd_home: Path,
    api: int = DEFAULT_API,
    require_avd: bool = False,
) -> int:
    java_home, version = find_existing_java()
    local_java = java_binary(sdk_root / "jdk")
    if local_java.is_file() and java_major(local_java) >= 17:
        java_home, version = sdk_root / "jdk", java_major(local_java)
    emulator = sdk_root / "emulator" / ("emulator.exe" if os.name == "nt" else "emulator")
    manager = sdkmanager_path(sdk_root)
    image_dir = _system_image_dir(sdk_root, api)
    image = image_dir / "system.img"
    avds = sorted(path.stem for path in avd_home.glob("*.ini")) if avd_home.is_dir() else []
    avd_problems = {name: _avd_problem(avd_home, name) for name in avds}
    avd_ok = bool(avds) and all(not problem for problem in avd_problems.values())
    log(f"项目: {PROJECT}")
    log(f"SDK: {sdk_root} ({'已存在' if sdk_root.exists() else '缺失'})")
    log(f"AVD: {avd_home} ({', '.join(avds) if avds else '无'})")
    for name, problem in avd_problems.items():
        log(f"  - {name}: {'可用' if not problem else problem}")
    log(f"Java: {java_home or '未找到'} (版本 {version}, 需要 >=17)")
    log(f"emulator: {emulator if emulator.is_file() else '缺失'}")
    log(f"sdkmanager: {manager if manager.is_file() else '缺失'}")
    log(f"system image: {image_dir} ({'已存在' if image.is_file() else '缺失'})")
    sdk_ok = (
        version >= 17
        and emulator.is_file()
        and manager.is_file()
        and image.is_file()
    )
    if require_avd and not avd_ok:
        log(f"AVD 检查失败；{android_setup_hint()}（加 --force 可强制重装），或加 --no-avd 只检查 SDK。")
        return 1
    return 0 if sdk_ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="安装 Badger 的项目内 Android SDK / AVD")
    parser.add_argument("--sdk-root", default=str(DEFAULT_SDK), help="项目内 SDK 目录")
    parser.add_argument("--avd-home", default=str(DEFAULT_AVD), help="项目内 AVD 目录")
    parser.add_argument("--api", type=int, default=DEFAULT_API, help="system image API 级别")
    parser.add_argument("--avd-name", default="badger-api34", help="创建的 AVD 名称")
    parser.add_argument("--proxy", default="", help="下载代理，例如 http://127.0.0.1:7897")
    parser.add_argument(
        "--region",
        default="auto",
        help="下载源地区：auto（按公网 IP 检测）或 ISO 国家码，例如 CN",
    )
    parser.add_argument("--no-avd", dest="with_avd", action="store_false", help="只安装 SDK，不创建 AVD")
    parser.add_argument("--force", action="store_true", help="强制重新下载/覆盖")
    parser.add_argument("--dry-run", action="store_true", help="只打印命令，不下载/安装")
    parser.add_argument("--check", action="store_true", help="检查项目内环境后退出")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    sdk_root = Path(args.sdk_root).expanduser().resolve()
    avd_home = Path(args.avd_home).expanduser().resolve()
    if args.check:
        return check(sdk_root, avd_home, args.api, require_avd=args.with_avd)

    region = resolve_region(args.region, args.proxy)
    source = source_for_region(region)
    log(f"项目: {PROJECT}")
    log(f"SDK:  {sdk_root}")
    log(f"AVD:  {avd_home}")
    log(f"镜像: {image_package(args.api)}")
    log(f"地区: {region or '未知（IP 检测失败）'}；下载源: {source.label}")
    if source.mirror:
        log("说明: SDK 使用 SDK_TEST_BASE_URL 指向国内仓库；失败会自动回退官方源。")
    log("提示: 首次安装约需 2-4 GB 磁盘和较长时间。")
    if args.proxy:
        log(f"代理: {args.proxy}")
    if args.dry_run:
        log(f"JDK URL: {adoptium_url(region)}")
        log(f"cmdline-tools URL: {cmdline_archive_url(region)}")

    java_home = ensure_java(
        sdk_root,
        proxy=args.proxy,
        dry_run=args.dry_run,
        region=region,
    )
    ensure_cmdline_tools(
        sdk_root,
        proxy=args.proxy,
        force=args.force,
        dry_run=args.dry_run,
        region=region,
    )
    accept_licenses(
        sdk_root,
        java_home,
        avd_home,
        proxy=args.proxy,
        dry_run=args.dry_run,
        region=region,
    )
    install_packages(
        sdk_root,
        java_home,
        avd_home,
        args.api,
        proxy=args.proxy,
        dry_run=args.dry_run,
        region=region,
    )
    if args.with_avd:
        create_avd(
            sdk_root,
            java_home,
            avd_home,
            args.avd_name,
            args.api,
            force=args.force,
            dry_run=args.dry_run,
        )
    if not args.dry_run:
        write_env_files(sdk_root, avd_home, java_home)

    emulator = sdk_root / "emulator" / ("emulator.exe" if os.name == "nt" else "emulator")
    log("")
    log("完成。项目内环境：")
    log(f"  SDK:       {sdk_root}")
    log(f"  AVD:       {avd_home}")
    log(f"  emulator:  {emulator}")
    log("启动 GUI 后点击“检测 / 刷新 AVD”，或直接运行：")
    if os.name == "nt":
        log(f'  "{emulator}" -avd {args.avd_name}')
    else:
        log(f'  "{emulator}" -avd {args.avd_name}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
