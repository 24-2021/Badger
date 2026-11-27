"""Local JADX installation for Badger.

The project keeps its decompiler under ``tools/jadx`` and a matching Java
runtime under ``tools/jre17`` so APK analysis works without a system-wide
JADX or JDK installation.  Both directories are local build artifacts and
are intentionally git-ignored; ``install()`` recreates them.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile
from typing import Callable, List, Optional

from .app_paths import APP_DIR

PROJECT_ROOT = APP_DIR
JADX_DIR = os.path.join(PROJECT_ROOT, "tools", "jadx")
JRE_DIR = os.path.join(PROJECT_ROOT, "tools", "jre17")
JADX_VERSION = "1.5.7"
JADX_URL = f"https://github.com/skylot/jadx/releases/download/v{JADX_VERSION}/jadx-{JADX_VERSION}.zip"

def _jre_url() -> str:
    """Adoptium JRE 17 download URL for the current OS and CPU."""
    system = platform.system().lower()
    machine = platform.machine().lower()
    os_name = {"windows": "windows", "darwin": "mac"}.get(system, "linux")
    arch = "aarch64" if machine in ("arm64", "aarch64") else "x64"
    return (
        f"https://api.adoptium.net/v3/binary/latest/17/ga/{os_name}/{arch}/jre/hotspot/"
        "normal/eclipse?project=jdk"
    )


JRE_URL = _jre_url()
JRE_ARCHIVE = "jre.zip" if os.name == "nt" else "jre.tar.gz"
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _launcher_names() -> List[str]:
    if os.name == "nt":
        return ["jadx-badger.cmd", "bin/jadx.bat", "bin/jadx.cmd", "jadx.bat"]
    return ["jadx-badger", "bin/jadx"]


def find_bundled_jadx(root: str = PROJECT_ROOT) -> str:
    for relative in (
        os.path.join("tools", "jadx"),
        os.path.join("vendor", "jadx"),
        "jadx-cli",
    ):
        base = os.path.join(root, relative)
        for name in _launcher_names():
            path = os.path.join(base, *name.split("/"))
            if os.path.isfile(path):
                return os.path.abspath(path)
    return ""


def _java_home() -> str:
    bundled = os.path.join(JRE_DIR, "bin", "java.exe" if os.name == "nt" else "java")
    return JRE_DIR if os.path.isfile(bundled) else ""


def write_launcher(jadx_dir: str = JADX_DIR, jre_dir: str = JRE_DIR) -> str:
    """Create a launcher that pins JADX to the bundled JRE when present."""
    os.makedirs(jadx_dir, exist_ok=True)
    java_name = "java.exe" if os.name == "nt" else "java"
    relative = os.path.relpath(jre_dir, jadx_dir)
    if os.name == "nt":
        path = os.path.join(jadx_dir, "jadx-badger.cmd")
        win_rel = relative.replace("/", "\\")
        lines = [
            "@echo off",
            "setlocal",
            f'if exist "%~dp0{win_rel}\\bin\\java.exe" (',
            f'  set "JAVA_HOME=%~dp0{win_rel}"',
            ") else (",
            '  set "JAVA_HOME="',
            ")",
            '"%~dp0bin\\jadx.bat" %*',
            "exit /b %ERRORLEVEL%",
        ]
    else:
        path = os.path.join(jadx_dir, "jadx-badger")
        posix_rel = relative.replace("\\", "/")
        lines = [
            "#!/bin/sh",
            'DIR="$(cd "$(dirname "$0")" && pwd)"',
            f'if [ -x "$DIR/{posix_rel}/bin/{java_name}" ]; then JAVA_HOME="$DIR/{posix_rel}"; export JAVA_HOME; fi',
            'exec "$DIR/bin/jadx" "$@"',
        ]
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    if os.name != "nt":
        os.chmod(path, 0o755)
        # zipfile does not keep the executable bit, so restore it for the
        # JADX launchers and the bundled JRE binaries.
        for bin_dir in (
            os.path.join(jadx_dir, "bin"),
            os.path.join(jre_dir, "bin"),
        ):
            if os.path.isdir(bin_dir):
                for name in os.listdir(bin_dir):
                    # Only known native/launcher binaries need +x; do not
                    # chmod every regular file (scripts, licenses, configs).
                    if name.split(".")[0] in {"jadx", "java", "keytool", "jarsigner", "javap"}:
                        entry = os.path.join(bin_dir, name)
                        if os.path.isfile(entry):
                            os.chmod(entry, 0o755)
    return path


def _download(url: str, destination: str, log: Callable[[str], None]) -> None:
    proxies = {}
    proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
    )
    if proxy:
        proxies = {"http": proxy, "https": proxy}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies)) if proxies else urllib.request.build_opener()
    log(f"下载 {url}")
    partial = destination + ".part"
    try:
        with opener.open(url, timeout=120) as response, open(partial, "wb") as handle:
            total = int(response.headers.get("Content-Length") or 0)
            read = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                handle.write(chunk)
                read += len(chunk)
                if total:
                    log(f"  {read * 100 // total}% ({read // (1024 * 1024)} MiB)")
        if total and read != total:
            raise RuntimeError(f"下载不完整: 期望 {total} 字节, 实际 {read} 字节")
        os.replace(partial, destination)
    finally:
        try:
            os.remove(partial)
        except OSError:
            pass
    log(f"下载完成: {os.path.basename(destination)}")


def _check_member(root: str, name: str) -> None:
    """Refuse archive entries that would land outside ``root``."""
    base = os.path.realpath(root)
    destination = os.path.realpath(os.path.join(root, name))
    try:
        inside = not os.path.isabs(name) and os.path.commonpath([base, destination]) == base
    except ValueError:
        inside = False
    if not inside:
        raise RuntimeError(f"归档包含越界路径，已拒绝解压: {name}")


def _safe_extract(archive: str, temp: str) -> None:
    if archive.endswith(".zip"):
        with zipfile.ZipFile(archive) as bundle:
            for member in bundle.infolist():
                _check_member(temp, member.filename)
            bundle.extractall(temp)
        return
    with tarfile.open(archive) as bundle:
        for member in bundle.getmembers():
            _check_member(temp, member.name)
            if member.issym():
                _check_member(temp, os.path.join(os.path.dirname(member.name), member.linkname))
            elif member.islnk():
                _check_member(temp, member.linkname)
            elif member.isdev():
                raise RuntimeError(f"归档包含设备文件，已拒绝解压: {member.name}")
        try:
            bundle.extractall(temp, filter="data")
        except TypeError:  # Python without extraction filters (members checked above)
            bundle.extractall(temp)


def _extract_flatten(archive: str, target: str, log: Callable[[str], None]) -> None:
    with tempfile.TemporaryDirectory(prefix="badger-jadx-") as temp:
        _safe_extract(archive, temp)
        entries = [os.path.join(temp, name) for name in os.listdir(temp)]
        if not entries:
            raise RuntimeError(f"压缩包为空，无法安装: {os.path.basename(archive)}")
        source = entries[0] if len(entries) == 1 and os.path.isdir(entries[0]) else temp
        # macOS JRE tarballs nest the runtime under Contents/Home.
        mac_home = os.path.join(source, "Contents", "Home")
        if os.path.isdir(mac_home):
            source = mac_home
        # Only replace the previous install after the archive extracted cleanly.
        if os.path.isdir(target):
            shutil.rmtree(target)
        os.makedirs(target, exist_ok=True)
        for name in os.listdir(source):
            shutil.move(os.path.join(source, name), os.path.join(target, name))
    log(f"已解压到 {target}")


def install(
    log: Callable[[str], None] = print,
    force: bool = False,
    with_jre: bool = True,
) -> str:
    """Download JADX (and JRE 17) into the project and return the launcher."""
    existing = find_bundled_jadx()
    os.makedirs(os.path.join(PROJECT_ROOT, "tools"), exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="badger-jadx-dl-") as temp:
        if existing and not force:
            log(f"已存在本地 jadx: {existing}")
        else:
            jadx_zip = os.path.join(temp, "jadx.zip")
            _download(JADX_URL, jadx_zip, log)
            _extract_flatten(jadx_zip, JADX_DIR, log)
        if with_jre and not os.path.isfile(
            os.path.join(JRE_DIR, "bin", "java.exe" if os.name == "nt" else "java")
        ):
            jre_archive = os.path.join(temp, JRE_ARCHIVE)
            try:
                _download(JRE_URL, jre_archive, log)
                _extract_flatten(jre_archive, JRE_DIR, log)
            except Exception as exc:
                log(f"JRE 17 下载失败: {exc}（将尝试系统 Java）")
    launcher = write_launcher()
    log(f"本地 jadx 就绪: {launcher}")
    java_home = _java_home()
    if java_home:
        log(f"JAVA_HOME={java_home}")
    return launcher


def version(launcher: str = "") -> str:
    executable = launcher or find_bundled_jadx() or write_launcher()
    command: List[str] = [executable, "--version"]
    if os.name == "nt" and executable.lower().endswith((".cmd", ".bat")):
        command = ["cmd", "/c", *command]
    try:
        proc = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
            creationflags=_CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"不可用: {exc}"
    text = proc.stdout.decode("utf-8", errors="replace").strip()
    return text.splitlines()[0] if text else f"退出码 {proc.returncode}"
