"""Local JADX installation for app-kai.

The project keeps its decompiler under ``tools/jadx`` and a matching Java
runtime under ``tools/jre17`` so APK analysis works without a system-wide
JADX or JDK installation.  Both directories are local build artifacts and
are intentionally git-ignored; ``install()`` recreates them.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from typing import Callable, List, Optional

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JADX_DIR = os.path.join(PROJECT_ROOT, "tools", "jadx")
JRE_DIR = os.path.join(PROJECT_ROOT, "tools", "jre17")
JADX_VERSION = "1.5.7"
JADX_URL = f"https://github.com/skylot/jadx/releases/download/v{JADX_VERSION}/jadx-{JADX_VERSION}.zip"
JRE_URL = (
    "https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jre/hotspot/"
    "normal/eclipse?project=jdk"
)
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _launcher_names() -> List[str]:
    if os.name == "nt":
        return ["jadx-appkai.cmd", "bin/jadx.bat", "bin/jadx.cmd", "jadx.bat"]
    return ["jadx-appkai", "bin/jadx"]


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
        path = os.path.join(jadx_dir, "jadx-appkai.cmd")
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
        path = os.path.join(jadx_dir, "jadx-appkai")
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
    with opener.open(url, timeout=120) as response, open(destination, "wb") as handle:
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
    log(f"下载完成: {os.path.basename(destination)}")


def _extract_flatten(archive: str, target: str, log: Callable[[str], None]) -> None:
    with tempfile.TemporaryDirectory(prefix="appkai-jadx-") as temp:
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(temp)
        entries = [os.path.join(temp, name) for name in os.listdir(temp)]
        source = entries[0] if len(entries) == 1 and os.path.isdir(entries[0]) else temp
        os.makedirs(target, exist_ok=True)
        for name in os.listdir(source):
            src = os.path.join(source, name)
            dst = os.path.join(target, name)
            if os.path.isdir(dst):
                shutil.rmtree(dst)
            elif os.path.exists(dst):
                os.remove(dst)
            shutil.move(src, dst)
    log(f"已解压到 {target}")


def install(
    log: Callable[[str], None] = print,
    force: bool = False,
    with_jre: bool = True,
) -> str:
    """Download JADX (and JRE 17) into the project and return the launcher."""
    existing = find_bundled_jadx()
    os.makedirs(os.path.join(PROJECT_ROOT, "tools"), exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="appkai-jadx-dl-") as temp:
        if existing and not force:
            log(f"已存在本地 jadx: {existing}")
        else:
            jadx_zip = os.path.join(temp, "jadx.zip")
            _download(JADX_URL, jadx_zip, log)
            if os.path.isdir(JADX_DIR):
                shutil.rmtree(JADX_DIR)
            _extract_flatten(jadx_zip, JADX_DIR, log)
        if with_jre and not os.path.isfile(
            os.path.join(JRE_DIR, "bin", "java.exe" if os.name == "nt" else "java")
        ):
            jre_zip = os.path.join(temp, "jre.zip")
            try:
                _download(JRE_URL, jre_zip, log)
                if os.path.isdir(JRE_DIR):
                    shutil.rmtree(JRE_DIR)
                _extract_flatten(jre_zip, JRE_DIR, log)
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
