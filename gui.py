"""Badger — Android application security debugging GUI."""
from __future__ import annotations

import json
import os
import posixpath
import queue
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.request
from datetime import datetime
from http.client import responses as HTTP_REASONS
from typing import List
from urllib.parse import urlsplit

from PySide6.QtCore import QEvent, QProcess, QStandardPaths, QTimer, Qt, QUrl
from PySide6.QtGui import (
    QBrush,
    QColor,
    QDesktopServices,
    QFont,
    QIcon,
    QKeySequence,
    QShortcut,
    QTextCursor,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QSplitter,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from src.adb import Adb, AdbError, PackageInfo, find_adb, valid_package
from src.adb_shell import AdbShellSession
from src.adbspy import AdbSpyError, parse_ls, remote_path
from src.android_setup import main as run_android_setup
from src.android_setup import set_log_sink as set_android_setup_log
from src.app_paths import APP_DIR, RESOURCE_DIR, app_path, ensure_runtime_assets
from src.automation import (
    AutomationError,
    AutomationSession,
    deploy_frida_server,
    frida_module_version,
    frida_server_assets,
)
from src.crypto_tools import analyze_payload, format_analysis, transform_payload
from src.dynamic_crypto import analyze_crypto_events, format_matches
from src.apk_analysis import (
    AnalysisResult,
    Finding,
    analyze,
    detect_jadx,
    export_html,
    export_json,
    export_source_tree,
    load_custom_rules,
)
from src.emulator import (
    EmulatorError,
    cleanup_stale_emulators,
    configure_project_android_env,
    emulator_avd_name,
    external_emulator_addresses,
    find_emulator,
    install_apk,
    list_avds,
    log_tail,
    probe_external_emulators,
    project_avd_home,
    project_sdk_root,
    start_avd,
    stop_emulator,
    wait_for_boot,
)
from src.frida_manager import FridaError, FridaManager
from src.hook_catalog import HookInfo, discover_hooks, read_script
from src.i18n import (
    LANGUAGES,
    install as install_i18n,
    language as ui_language,
    retranslate_all,
    set_language,
    source_text,
    tr,
)
from src.jadx_setup import install as install_local_jadx
from src.jadx_setup import version as jadx_local_version
from src.mcp_log import level_of as mcp_level_of
from src.mcp_log import log_path as mcp_log_path
from src.mcp_log import note as mcp_note
from src.mcp_log import strip_prefix as mcp_strip_prefix
from src.mumu import find_mumu_cli, prepare_instance
from src.server_audit import CHECK_ORDER, CHECK_TITLES
from src.terminal import TerminalView
from src.ui_theme import (
    AnimatedStackedWidget,
    LogView,
    StatusDot,
    THEMES,
    build_qss,
    configure_fonts,
    make_button,
    make_card,
    make_entry,
    make_label,
    mono_font,
    ui_font,
)

BASE_DIR = APP_DIR
APP_VERSION = "1.3.8"
ADBSPY_EDIT_MAX = 2 * 1024 * 1024
HOOK_DIR = os.path.join(BASE_DIR, "hook_scripts")
ANALYSIS_DIR = os.path.join(BASE_DIR, "analysis")
CUSTOM_RULES_FILE = os.path.join(BASE_DIR, "patterns.json")
CONFIG_FILE = os.path.join(BASE_DIR, "gui_config.json")
PROJECT_PATH_KEYS = ("adb_path", "jadx_path", "emulator_path", "output_dir")
BUNDLED_ADB = os.path.join("platform-tools", "adb.exe" if os.name == "nt" else "adb")

ensure_runtime_assets()
os.makedirs(HOOK_DIR, exist_ok=True)
os.makedirs(ANALYSIS_DIR, exist_ok=True)
configure_project_android_env()

DEFAULT_CONFIG = {
    "theme": "dark",
    "language": "zh",
    "adb_path": BUNDLED_ADB,
    "jadx_path": "",
    "emulator_path": "",
    "output_dir": "analysis",
    "device_serial": "",
    "adb_connect_addr": "",
    "last_package": "",
    "spawn_mode": True,
    "auto_hooks": [],
    "logcat_level": "V",
    "upstream_proxy_enabled": False,
    "upstream_proxy_host": "127.0.0.1",
    "upstream_proxy_port": 8080,
    "font_ui": "Microsoft YaHei UI" if sys.platform != "darwin" else "PingFang SC",
    # Qt maps 1pt to 1px on macOS (72 DPI) but ~1.33px on Windows (96 DPI),
    # so the same number renders noticeably smaller on a Mac.
    "font_ui_size": 9 if sys.platform != "darwin" else 13,
    "font_mono": "Consolas" if sys.platform != "darwin" else "Menlo",
    "font_mono_size": 9 if sys.platform != "darwin" else 12,
}

def terminate_process_tree(proc: subprocess.Popen, timeout: float = 5.0) -> None:
    """Stop a child and its PyInstaller one-file bootloader descendant."""
    if proc.poll() is not None:
        return
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
    else:
        proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()


def mcp_probe(command: List[str], cwd: str = BASE_DIR, timeout: int = 30) -> dict:
    """Start the stdio MCP server and verify initialize/tools/list in one shot."""
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "badger-gui", "version": APP_VERSION},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]
    payload = "\n".join(json.dumps(item, ensure_ascii=False) for item in requests) + "\n"
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    proc = subprocess.Popen(
        command,
        cwd=cwd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        creationflags=flags,
    )
    try:
        stdout, stderr = proc.communicate(payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise RuntimeError(f"MCP 自检超时（{timeout}s）")
    if proc.returncode != 0:
        raise RuntimeError(f"MCP 进程退出码 {proc.returncode}: {stderr.strip()}")
    responses = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        try:
            responses.append(json.loads(line))
        except ValueError:
            continue
    init = next((item for item in responses if item.get("id") == 1), None)
    tools = next((item for item in responses if item.get("id") == 2), None)
    if not init or "result" not in init:
        raise RuntimeError(f"MCP initialize 无有效响应: {stderr.strip() or stdout.strip()}")
    if not tools or "result" not in tools:
        raise RuntimeError(f"MCP tools/list 无有效响应: {stderr.strip() or stdout.strip()}")
    names = [tool.get("name", "") for tool in tools["result"].get("tools", [])]
    return {
        "protocol": init["result"].get("protocolVersion", ""),
        "server": init["result"].get("serverInfo", {}).get("name", ""),
        "version": init["result"].get("serverInfo", {}).get("version", ""),
        "tools": len(names),
        "tool_names": names,
    }


MENU = [
    ("control", "◉", "控制台"),
    ("certs", "⚿", "证书安装"),
    ("apps", "▦", "应用管理"),
    ("hook", "◈", "Hook 脚本"),
    ("editor", "✎", "脚本编辑器"),
    ("capture", "⇄", "API 捕获"),
    ("adbspy", "⌁", "ADBSpy"),
    ("analysis", "◆", "APK 分析"),
    ("auto", "⌘", "AI 自动化"),
    ("logcat", "≣", "Logcat"),
    ("logs", "≡", "运行日志"),
    ("mcp", "▤", "MCP 日志"),
]


def _absolute_config_path(value: str) -> str:
    """Resolve a config path; project-relative values are supported."""
    value = str(value or "").strip()
    if not value:
        return ""
    value = os.path.expandvars(os.path.expanduser(value))
    if os.path.isabs(value):
        return os.path.normpath(value)
    has_separator = os.sep in value or (os.altsep is not None and os.altsep in value)
    candidate = os.path.join(BASE_DIR, value)
    if has_separator or os.path.isfile(candidate) or os.path.isdir(candidate):
        return os.path.normpath(os.path.abspath(candidate))
    return value


def _saved_config_path(value: str) -> str:
    """Store paths inside the checkout as forward-slash relative paths."""
    value = str(value or "").strip()
    if not value:
        return ""
    absolute = _absolute_config_path(value)
    try:
        inside = os.path.commonpath(
            [os.path.normcase(absolute), os.path.normcase(BASE_DIR)]
        ) == os.path.normcase(BASE_DIR)
    except ValueError:
        inside = False
    if inside:
        return os.path.relpath(absolute, BASE_DIR).replace("\\", "/")
    return absolute.replace("\\", "/")


def load_config() -> dict:
    config = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as handle:
            stored = json.load(handle)
        if isinstance(stored, dict):
            config.update(stored)
    except (OSError, ValueError):
        pass

    for key in PROJECT_PATH_KEYS:
        config[key] = _absolute_config_path(str(config.get(key, "")))
    if str(config.get("language", "")) not in {code for code, _name in LANGUAGES}:
        config["language"] = "zh"
    if not config.get("adb_path"):
        config["adb_path"] = _absolute_config_path(DEFAULT_CONFIG["adb_path"])
    if not config.get("output_dir"):
        config["output_dir"] = _absolute_config_path(DEFAULT_CONFIG["output_dir"])

    jadx = str(config.get("jadx_path", ""))
    if jadx and (
        not os.path.isfile(jadx)
        or os.path.basename(jadx).lower().endswith((".apk", ".zip", ".jar", ".dex"))
    ):
        config["jadx_path"] = ""
    return config


def save_config(config: dict) -> None:
    payload = dict(config)
    for key in PROJECT_PATH_KEYS:
        payload[key] = _saved_config_path(str(payload.get(key, "")))
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
    except OSError:
        pass


SORT_ROLE = int(Qt.ItemDataRole.UserRole) + 1


class SortableItem(QTableWidgetItem):
    """Table item sorted by an explicit key instead of its display text."""

    def __lt__(self, other) -> bool:
        left = self.data(SORT_ROLE)
        right = other.data(SORT_ROLE) if isinstance(other, QTableWidgetItem) else None
        if left is None:
            left = self.text()
        if right is None:
            right = other.text() if isinstance(other, QTableWidgetItem) else str(other)
        try:
            return left < right
        except TypeError:
            return str(left) < str(right)


class CryptoDialog(QDialog):
    """Decode/decrypt one captured request or response body."""

    TARGETS = (
        ("响应体", "resp"),
        ("请求体", "req"),
        ("响应报文", "resp_raw"),
        ("请求报文", "req_raw"),
    )

    def __init__(self, parent, record: dict, events: list | None = None):
        super().__init__(parent)
        self._record = record if isinstance(record, dict) else {}
        self._events = [item for item in (events or []) if isinstance(item, dict)]
        self.setWindowTitle("请求 / 响应 解密与解码")
        self.resize(1120, 880)
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(8)

        head = QHBoxLayout()
        head.addWidget(make_label("目标", cls="muted"))
        self.target_combo = QComboBox()
        for title, value in self.TARGETS:
            self.target_combo.addItem(title, value)
        self.target_combo.currentIndexChanged.connect(self._load_target)
        head.addWidget(self.target_combo, 1)
        self.count_label = make_label("", cls="muted")
        head.addWidget(self.count_label)
        head.addWidget(make_label("Frida 事件", cls="muted"))
        self.event_combo = QComboBox()
        self.event_combo.setMinimumWidth(320)
        if self._events:
            for index, event in enumerate(self._events[-120:]):
                text = " ".join(
                    str(event.get(key, ""))
                    for key in ("time", "op", "algorithm", "mode")
                    if event.get(key)
                )
                self.event_combo.addItem(text or f"事件 {index + 1}", event)
        else:
            self.event_combo.addItem("暂无 crypto 事件", None)
        head.addWidget(self.event_combo, 1)
        self.event_key_btn = make_button("填入密钥", self._fill_event_key)
        self.event_input_btn = make_button("填入输入", self._fill_event_input)
        self.auto_match_btn = make_button("自动匹配", self._auto_match, cls="primary")
        head.addWidget(self.event_key_btn)
        head.addWidget(self.event_input_btn)
        head.addWidget(self.auto_match_btn)
        root.addLayout(head)

        spec_row = QHBoxLayout()
        spec_row.addWidget(make_label("操作", cls="muted"))
        self.action_combo = QComboBox()
        self.action_combo.addItem("自动分析", "analyze")
        self.action_combo.addItem("自动解码", "decode")
        self.action_combo.addItem("解密", "decrypt")
        self.action_combo.addItem("加密", "encrypt")
        spec_row.addWidget(self.action_combo)
        spec_row.addWidget(make_label("算法", cls="muted"))
        self.algorithm_combo = QComboBox()
        self.algorithm_combo.setEditable(True)
        for name in ("AES", "DES", "3DES", "RC4", "XOR", "RSA"):
            self.algorithm_combo.addItem(name)
        spec_row.addWidget(self.algorithm_combo)
        spec_row.addWidget(make_label("模式", cls="muted"))
        self.mode_combo = QComboBox()
        self.mode_combo.setEditable(True)
        for name in ("CBC", "ECB", "CTR", "CFB", "OFB", "GCM"):
            self.mode_combo.addItem(name)
        spec_row.addWidget(self.mode_combo)
        spec_row.addWidget(make_label("填充", cls="muted"))
        self.padding_combo = QComboBox()
        self.padding_combo.setEditable(True)
        for name in ("pkcs7", "none", "zero", "oaep-sha256", "oaep-sha1", "pkcs1v15"):
            self.padding_combo.addItem(name)
        spec_row.addWidget(self.padding_combo)
        spec_row.addWidget(make_label("输入", cls="muted"))
        self.input_format_combo = QComboBox()
        for name in ("auto", "text", "base64", "hex", "url"):
            self.input_format_combo.addItem(name)
        spec_row.addWidget(self.input_format_combo)
        spec_row.addWidget(make_label("输出", cls="muted"))
        self.output_format_combo = QComboBox()
        for name in ("auto", "text", "base64", "hex"):
            self.output_format_combo.addItem(name)
        spec_row.addWidget(self.output_format_combo)
        root.addLayout(spec_row)

        key_row = QHBoxLayout()
        key_row.addWidget(make_label("密钥", cls="muted"))
        self.key_input = make_entry("UTF-8 / hex / base64；RSA 粘贴 PEM")
        key_row.addWidget(self.key_input, 2)
        self.key_format_combo = QComboBox()
        for name in ("auto", "hex", "base64", "utf8", "pem"):
            self.key_format_combo.addItem(name)
        key_row.addWidget(self.key_format_combo)
        key_row.addWidget(make_label("IV", cls="muted"))
        self.iv_input = make_entry("CBC/CTR/CFB/OFB/GCM 需要")
        key_row.addWidget(self.iv_input, 2)
        self.iv_format_combo = QComboBox()
        for name in ("auto", "hex", "base64", "utf8"):
            self.iv_format_combo.addItem(name)
        key_row.addWidget(self.iv_format_combo)
        key_row.addWidget(make_label("Tag", cls="muted"))
        self.tag_input = make_entry("GCM tag")
        key_row.addWidget(self.tag_input, 1)
        root.addLayout(key_row)

        aad_row = QHBoxLayout()
        aad_row.addWidget(make_label("AAD", cls="muted"))
        self.aad_input = make_entry("GCM 附加认证数据，可留空")
        aad_row.addWidget(self.aad_input, 1)
        self.run_btn = make_button("执行", self._run, cls="primary")
        self.analyze_btn = make_button("重新分析", self._analyze)
        self.copy_btn = make_button("复制结果", self._copy_result)
        self.save_btn = make_button("保存到 analysis", self._save_result)
        aad_row.addWidget(self.analyze_btn)
        aad_row.addWidget(self.run_btn)
        aad_row.addWidget(self.copy_btn)
        aad_row.addWidget(self.save_btn)
        root.addLayout(aad_row)

        self.status_label = make_label("", cls="muted")
        root.addWidget(self.status_label)
        root.addWidget(make_label("输入（可直接改）", bold=True))
        self.input_view = QPlainTextEdit()
        self.input_view.setFont(mono_font())
        self.input_view.setMinimumHeight(150)
        root.addWidget(self.input_view, 2)
        root.addWidget(make_label("自动分析", bold=True))
        self.analysis_view = QPlainTextEdit()
        self.analysis_view.setReadOnly(True)
        self.analysis_view.setFont(mono_font())
        self.analysis_view.setMinimumHeight(150)
        root.addWidget(self.analysis_view, 2)
        root.addWidget(make_label("输出", bold=True))
        self.output_view = QPlainTextEdit()
        self.output_view.setReadOnly(True)
        self.output_view.setFont(mono_font())
        self.output_view.setMinimumHeight(150)
        root.addWidget(self.output_view, 3)

        self._load_target()

    def _content_type(self, response: bool) -> str:
        headers = str(self._record.get("resp_headers" if response else "req_headers") or "")
        for line in headers.splitlines():
            if line.lower().startswith("content-type:"):
                return line.split(":", 1)[1].strip()
        return ""

    def _packet(self, response: bool) -> str:
        prefix = "resp" if response else "req"
        headers = str(self._record.get(f"{prefix}_headers") or "")
        body = str(self._record.get(f"{prefix}_body") or "")
        if prefix == "req":
            first = f"{self._record.get('method', 'GET')} {self._record.get('url', '')}"
        else:
            first = f"HTTP {self._record.get('status', '')} {self._record.get('reason', '')}".strip()
        parts = [first] if first else []
        if headers:
            parts.append(headers)
        if body:
            parts.append("")
            parts.append(body)
        return "\n".join(parts).strip()

    def _text_for(self, target: str) -> str:
        if target == "req_raw":
            return self._packet(False)
        if target == "resp_raw":
            return self._packet(True)
        key = "resp_body" if target == "resp" else "req_body"
        return str(self._record.get(key) or "")

    def _load_target(self) -> None:
        text = self._text_for(str(self.target_combo.currentData() or "resp"))
        if not text and str(self.target_combo.currentData() or "").startswith("resp"):
            self.target_combo.setCurrentIndex(1)
            return
        self.input_view.setPlainText(text)
        self.count_label.setText(f"{len(text)} 字符")
        self.output_view.clear()
        self.status_label.setText("")
        self._analyze()

    def _analyze(self) -> None:
        text = self.input_view.toPlainText()
        response = str(self.target_combo.currentData() or "").startswith("resp")
        result = analyze_payload(text, self._content_type(response))
        self.analysis_view.setPlainText(format_analysis(result))

    def _run(self) -> None:
        action = str(self.action_combo.currentData() or "analyze")
        text = self.input_view.toPlainText()
        if action == "analyze":
            self._analyze()
            self.status_label.setText("分析完成")
            return
        if not text.strip():
            self.status_label.setText("输入为空")
            return
        if action == "decode":
            result = transform_payload(text, action="decode")
            if not result.get("ok"):
                self.output_view.setPlainText(f"失败: {result.get('error', '未知错误')}")
                return
            lines = [
                f"{stage.get('encoding')}: {stage.get('input_length')} -> {stage.get('output_length')} 字节"
                for stage in result.get("stages", [])
            ]
            lines.append("")
            lines.append(result.get("text") or result.get("hex", ""))
            self.output_view.setPlainText("\n".join(lines).strip())
            self.status_label.setText(f"解码到 {result.get('length', 0)} 字节")
            return
        input_format = str(self.input_format_combo.currentText())
        output_format = str(self.output_format_combo.currentText())
        algorithm = str(self.algorithm_combo.currentText()).strip() or "AES"
        mode = str(self.mode_combo.currentText()).strip()
        padding = str(self.padding_combo.currentText()).strip()
        result = transform_payload(
            text,
            action=action,
            algorithm=algorithm,
            mode=mode,
            padding=padding,
            key=self.key_input.text(),
            key_format=str(self.key_format_combo.currentText()),
            iv=self.iv_input.text(),
            iv_format=str(self.iv_format_combo.currentText()),
            input_format="" if input_format == "auto" else input_format,
            output_format="" if output_format == "auto" else output_format,
            tag=self.tag_input.text(),
            aad=self.aad_input.text(),
        )
        if not result.get("ok"):
            self.output_view.setPlainText(f"失败\n{result.get('error', '未知错误')}")
            self.status_label.setText("失败；检查密钥、IV、模式或填充")
            return
        lines = [
            f"{result.get('action')} 成功 · {result.get('algorithm')}/{result.get('mode')}/{result.get('padding_used')}",
            f"{result.get('input_bytes')} -> {result.get('output_bytes')} 字节"
            f" · 输入 {result.get('input_format')}"
            f" · 密钥 {result.get('key_format') or '-'}"
            f" · IV {result.get('iv_format') or '-'}",
        ]
        if result.get("warnings"):
            lines.append("提示: " + "；".join(result["warnings"]))
        if result.get("truncated"):
            lines.append(f"输出已截断到 {result.get('output_bytes')} 字节")
        if result.get("iv"):
            lines.append(f"IV/nonce: {result['iv']}")
        if result.get("tag"):
            lines.append(f"Tag: {result['tag']}")
        lines.append("")
        lines.append(result.get("text") or "(二进制输出，见下方 hex/base64)")
        lines.append("")
        lines.append("HEX:")
        lines.append(result.get("hex", ""))
        lines.append("")
        lines.append("BASE64:")
        lines.append(result.get("base64", ""))
        self.output_view.setPlainText("\n".join(lines).strip())
        self.status_label.setText(
            f"完成 · {result.get('algorithm')}/{result.get('mode')} · {result.get('output_bytes')} 字节"
        )

    def _auto_match(self) -> None:
        """Find the Frida event that produced the selected body and decrypt it."""
        if not self._events:
            self.status_label.setText("没有 Frida crypto 事件；先加载 crypto_trace.js")
            return
        target = str(self.target_combo.currentData() or "resp")
        result = analyze_crypto_events(self._record, self._events, target=target)
        self.analysis_view.setPlainText(
            format_analysis(result.get("analysis") or {})
            + "\n\n── Frida 事件匹配 ──\n"
            + format_matches(result)
        )
        matches = result.get("matches") or []
        if not matches:
            self.status_label.setText("未匹配到事件；检查目标 body 与 Hook 覆盖范围")
            return
        self.event_combo.clear()
        for match in matches:
            event = match.get("event") or {}
            label = " ".join(
                str(value)
                for value in (
                    match.get("op"),
                    match.get("algorithm"),
                    f"conf={match.get('confidence')}",
                    match.get("path"),
                )
                if value
            )
            self.event_combo.addItem(label or "crypto 事件", event)
        self.event_combo.setCurrentIndex(0)
        best = matches[0]
        decrypted = best.get("decrypt") or {}
        self._fill_event_key()
        if decrypted.get("ok") and decrypted.get("from_event"):
            self.input_view.setPlainText(str(decrypted.get("hex") or ""))
            self.input_format_combo.setCurrentText("hex")
            self.output_view.setPlainText(str(decrypted.get("text") or decrypted.get("hex") or ""))
            self.status_label.setText(
                f"自动匹配 {len(matches)} 个事件；该事件已记录明文"
            )
            return
        self.input_view.setPlainText(str(best.get("cipher_hex") or ""))
        self.input_format_combo.setCurrentText("hex")
        self.action_combo.setCurrentIndex(self.action_combo.findData("decrypt"))
        self._run()
        self.status_label.setText(
            f"自动匹配 {len(matches)} 个事件；{decrypted.get('error', '已尝试解密')}"
            if not decrypted.get("ok")
            else f"自动匹配 {len(matches)} 个事件；已解密"
        )

    def _fill_event_key(self) -> None:
        event = self.event_combo.currentData()
        if not isinstance(event, dict):
            self.status_label.setText("没有可用的 Frida 事件")
            return
        algorithm = str(event.get("algorithm") or "")
        parts = [part for part in algorithm.split("/") if part]
        if parts:
            self.algorithm_combo.setCurrentText(parts[0])
        if len(parts) > 1:
            self.mode_combo.setCurrentText(parts[1])
        if len(parts) > 2:
            self.padding_combo.setCurrentText(parts[2])
        key_hex = str(event.get("key_hex") or "")
        if key_hex:
            self.key_input.setText("hex:" + key_hex)
            self.key_format_combo.setCurrentText("hex")
        iv_hex = str(event.get("iv_hex") or "")
        if iv_hex:
            self.iv_input.setText("hex:" + iv_hex)
            self.iv_format_combo.setCurrentText("hex")
        tag_hex = str(event.get("tag_hex") or "")
        if tag_hex:
            self.tag_input.setText(tag_hex)
        aad_hex = str(event.get("aad_hex") or "")
        if aad_hex:
            try:
                self.aad_input.setText(bytes.fromhex(aad_hex).decode("utf-8", "replace"))
            except ValueError:
                self.aad_input.setText(aad_hex)
        self.status_label.setText(
            f"已填入 {event.get('op', '')} {algorithm}".strip() + " 的密钥/IV"
        )

    def _fill_event_input(self) -> None:
        event = self.event_combo.currentData()
        if not isinstance(event, dict):
            self.status_label.setText("没有可用的 Frida 事件")
            return
        value = str(event.get("input_hex") or event.get("output_hex") or "")
        if not value:
            self.status_label.setText("该事件没有记录输入/输出字节")
            return
        self.input_view.setPlainText(value)
        self.input_format_combo.setCurrentText("hex")
        self.output_format_combo.setCurrentText("auto")
        self.action_combo.setCurrentIndex(self.action_combo.findData("decrypt"))
        self.status_label.setText("已填入事件字节；再点“填入密钥”后执行解密")

    def _copy_result(self) -> None:
        QApplication.clipboard().setText(self.output_view.toPlainText())
        self.status_label.setText("结果已复制")

    def _save_result(self) -> None:
        text = self.output_view.toPlainText()
        if not text.strip():
            self.status_label.setText("没有可保存的结果")
            return
        default = os.path.join(ANALYSIS_DIR, f"crypto_{datetime.now():%Y%m%d_%H%M%S}.txt")
        path, _ = QFileDialog.getSaveFileName(self, "保存解密结果", default, "Text (*.txt);;All files (*)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as exc:
            self.status_label.setText(f"保存失败: {exc}")
            return
        self.status_label.setText(f"已保存到 {path}")


class AdbFileEditorDialog(QDialog):
    """Plain-text editor for one file on the selected Android device."""

    def __init__(self, path: str, text: str, on_save, parent=None) -> None:
        super().__init__(parent)
        self.path = path
        self._saved_text = text
        self._on_save = on_save
        self._saving = False
        self.setWindowTitle(f"编辑 · {path}")
        self.resize(920, 640)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(8)

        head = QHBoxLayout()
        head.setSpacing(8)
        path_label = make_label(path, cls="muted")
        path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        head.addWidget(path_label, 1)
        head.addWidget(make_label("UTF-8", cls="muted"))
        root.addLayout(head)

        self.editor = QPlainTextEdit()
        self.editor.setPlainText(text)
        self.editor.setFont(mono_font(1))
        self.editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.editor.setTabStopDistance(32)
        self.editor.textChanged.connect(self._refresh_state)
        root.addWidget(self.editor, 1)

        foot = QHBoxLayout()
        foot.setSpacing(8)
        self.state_label = make_label("", cls="muted")
        foot.addWidget(self.state_label, 1)
        self.save_btn = make_button("保存", self.save, cls="primary")
        self.save_btn.setEnabled(False)
        foot.addWidget(self.save_btn)
        self.close_btn = make_button("关闭", self.close)
        foot.addWidget(self.close_btn)
        root.addLayout(foot)

        self._save_shortcut = QShortcut(
            QKeySequence(QKeySequence.StandardKey.Save), self
        )
        self._save_shortcut.activated.connect(self.save)
        self._refresh_state()

    def is_dirty(self) -> bool:
        return self.editor.toPlainText() != self._saved_text

    def _refresh_state(self) -> None:
        if self._saving:
            return
        dirty = self.is_dirty()
        self.save_btn.setEnabled(dirty)
        self.state_label.setText("已修改" if dirty else "无修改")

    def save(self) -> None:
        if self._saving:
            return
        text = self.editor.toPlainText()
        if text == self._saved_text:
            self._refresh_state()
            return
        self._saving = True
        self.editor.setReadOnly(True)
        self.save_btn.setEnabled(False)
        self.close_btn.setEnabled(False)
        self.state_label.setText("保存中…")
        self._on_save(text)

    def save_ok(self, text: str) -> None:
        self._saving = False
        self._saved_text = text
        self.editor.setReadOnly(False)
        self.close_btn.setEnabled(True)
        self._refresh_state()
        self.state_label.setText("已保存到设备")

    def save_failed(self, message: str) -> None:
        self._saving = False
        self.editor.setReadOnly(False)
        self.close_btn.setEnabled(True)
        self._refresh_state()
        self.state_label.setText(f"保存失败: {message}")
        QMessageBox.warning(self, "保存失败", message)

    def cancel_save(self) -> None:
        """Return the editor to an editable state after its save is aborted."""
        if not self._saving:
            return
        self._saving = False
        self.editor.setReadOnly(False)
        self.close_btn.setEnabled(True)
        self._refresh_state()
        self.state_label.setText("保存已取消")

    def _confirm_close(self) -> bool:
        if self._saving:
            QMessageBox.information(self, "正在保存", "文件正在保存，请稍候。")
            return False
        if not self.is_dirty():
            return True
        answer = QMessageBox.question(
            self,
            "未保存的更改",
            "文件尚未保存，确定关闭？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return answer == QMessageBox.StandardButton.Yes

    def reject(self) -> None:
        if self._confirm_close():
            super().reject()

    def closeEvent(self, event) -> None:
        if not self._confirm_close():
            event.ignore()
            return
        event.accept()
        self.done(QDialog.DialogCode.Rejected)


class ApiAuditDialog(QDialog):
    """Server-side API inventory plus active probing for captured traffic."""

    def __init__(self, parent, session, package: str = ""):
        super().__init__(parent)
        self._session = session
        self._package = package if valid_package(package) else ""
        self._surface: dict = {}
        self._findings: list[dict] = []
        self._queue: queue.Queue = queue.Queue()
        self._busy = False
        self._closed = False
        self.setWindowTitle("服务端接口测试")
        self.resize(1180, 820)
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(8)

        head = QHBoxLayout()
        head.addWidget(make_label("主机", cls="muted"))
        self._host_combo = QComboBox()
        self._host_combo.setMinimumWidth(260)
        self._host_combo.addItem("全部主机", "")
        self._host_combo.currentIndexChanged.connect(lambda _: self._refresh_surface())
        head.addWidget(self._host_combo)
        head.addWidget(make_button("刷新接口", self._refresh_surface))
        self._summary = make_label("", cls="muted")
        head.addWidget(self._summary)
        head.addStretch()
        head.addWidget(
            make_label(f"归属: {self._package or '未选择包名（不落盘）'}", cls="muted")
        )
        root.addLayout(head)

        self._endpoint_table = QTableWidget(0, 8)
        self._endpoint_table.setHorizontalHeaderLabels(
            ["方法", "主机", "路径模板", "次数", "状态码", "鉴权头", "参数", "测试提示"]
        )
        self._endpoint_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._endpoint_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._endpoint_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._endpoint_table.setShowGrid(False)
        self._endpoint_table.setAlternatingRowColors(True)
        self._endpoint_table.verticalHeader().setVisible(False)
        self._endpoint_table.verticalHeader().setDefaultSectionSize(26)
        header = self._endpoint_table.horizontalHeader()
        for column in range(8):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        header.setSortIndicator(2, Qt.SortOrder.AscendingOrder)
        root.addWidget(self._endpoint_table, 3)

        scan_row = QHBoxLayout()
        scan_row.setSpacing(8)
        scan_row.addWidget(make_label("检查", cls="muted"))
        self._checks: dict = {}
        for key in ("unauth", "idor", "cors", "methods", "errors"):
            box = QCheckBox(CHECK_TITLES[key].split("（")[0])
            box.setChecked(True)
            box.setToolTip(CHECK_TITLES[key])
            self._checks[key] = box
            scan_row.addWidget(box)
        scan_row.addSpacing(8)
        scan_row.addWidget(make_label("请求预算", cls="muted"))
        self._max_requests = QSpinBox()
        self._max_requests.setRange(1, 200)
        self._max_requests.setValue(30)
        self._max_requests.setSuffix(" 请求")
        scan_row.addWidget(self._max_requests)
        self._btn_scan_selected = make_button("扫描选中", lambda: self._scan(True), cls="primary")
        self._btn_scan_selected.setToolTip("仅探测表格中选中的端点")
        scan_row.addWidget(self._btn_scan_selected)
        self._btn_scan_all = make_button("扫描全部", lambda: self._scan(False))
        self._btn_scan_all.setToolTip("探测当前表格中的全部端点")
        scan_row.addWidget(self._btn_scan_all)
        self._status = make_label("端点来自已捕获流量；只对授权目标探测", cls="muted")
        scan_row.addWidget(self._status, 1)
        root.addLayout(scan_row)

        self._findings_table = QTableWidget(0, 5)
        self._findings_table.setHorizontalHeaderLabels(["级别", "检查", "标题", "端点", "证据"])
        self._findings_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._findings_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._findings_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._findings_table.setShowGrid(False)
        self._findings_table.verticalHeader().setVisible(False)
        self._findings_table.verticalHeader().setDefaultSectionSize(26)
        find_header = self._findings_table.horizontalHeader()
        for column in range(5):
            find_header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        find_header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        find_header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._findings_table.itemDoubleClicked.connect(
            lambda item: self._show_finding(item.row())
        )
        root.addWidget(self._findings_table, 2)

        self._timer = QTimer(self)
        self._timer.setInterval(120)
        self._timer.timeout.connect(self._poll_scan)
        self._timer.start()
        self._refresh_surface()

    def _sync_hosts(self, hosts: list) -> None:
        current = self._host_combo.currentData() or ""
        names = [str(item.get("host", "")) for item in hosts if item.get("host")]
        self._host_combo.blockSignals(True)
        self._host_combo.clear()
        self._host_combo.addItem("全部主机", "")
        for name in names:
            self._host_combo.addItem(name, name)
        index = self._host_combo.findData(current)
        self._host_combo.setCurrentIndex(max(0, index))
        self._host_combo.blockSignals(False)

    def _refresh_surface(self) -> None:
        if self._closed:
            return
        try:
            everything = self._session.api_surface(limit=1000)
        except Exception as exc:  # noqa: BLE001 - surface is best effort
            self._status.setText(f"读取接口失败: {exc}")
            return
        self._sync_hosts(everything.get("hosts", []))
        host = self._host_combo.currentData() or ""
        try:
            surface = everything if not host else self._session.api_surface(host=host, limit=1000)
        except Exception as exc:  # noqa: BLE001
            self._status.setText(f"读取接口失败: {exc}")
            return
        self._surface = surface
        endpoints = list(surface.get("endpoints", []))
        endpoint_header = self._endpoint_table.horizontalHeader()
        sort_column = endpoint_header.sortIndicatorSection()
        sort_order = endpoint_header.sortIndicatorOrder()
        self._endpoint_table.setSortingEnabled(False)
        self._endpoint_table.setRowCount(0)
        for endpoint in endpoints:
            row = self._endpoint_table.rowCount()
            self._endpoint_table.insertRow(row)
            params = [f"q:{name}" for name in endpoint.get("query_keys", [])]
            params += [f"b:{name}" for name in endpoint.get("body_keys", [])]
            values = (
                endpoint.get("method", ""),
                endpoint.get("host", ""),
                endpoint.get("path_template", ""),
                endpoint.get("count", 0),
                ", ".join(str(value) for value in endpoint.get("statuses", [])) or "-",
                ", ".join(endpoint.get("auth_headers", [])) or "-",
                ", ".join(params) or "-",
                "；".join(endpoint.get("hints", [])),
            )
            for column, value in enumerate(values):
                item = SortableItem(str(value))
                item.setToolTip(
                    f"{endpoint.get('sample_url', '')}\n" + "；".join(endpoint.get("hints", []))
                )
                if column == 3:
                    item.setData(SORT_ROLE, int(value or 0))
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, endpoint)
                self._endpoint_table.setItem(row, column, item)
        self._endpoint_table.setSortingEnabled(True)
        self._endpoint_table.sortItems(sort_column, sort_order)
        self._summary.setText(
            f"{surface.get('total', 0)} 个接口 · {surface.get('records', 0)} 条记录"
        )

    def _selected_endpoints(self) -> list[dict]:
        rows = sorted({index.row() for index in self._endpoint_table.selectedIndexes()})
        result = []
        for row in rows:
            item = self._endpoint_table.item(row, 0)
            endpoint = item.data(Qt.ItemDataRole.UserRole) if item else None
            if isinstance(endpoint, dict):
                result.append(endpoint)
        return result

    def _scan(self, selected_only: bool) -> None:
        if self._busy:
            return
        endpoints = self._selected_endpoints() if selected_only else [
            self._endpoint_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
            for row in range(self._endpoint_table.rowCount())
            if self._endpoint_table.item(row, 0) is not None
        ]
        endpoints = [item for item in endpoints if isinstance(item, dict)]
        if not endpoints:
            self._status.setText("没有可扫描的接口；先抓包或刷新接口")
            return
        ids = sorted({int(item.get("sample_id", 0) or 0) for item in endpoints} - {0})
        if not ids:
            self._status.setText("接口缺少捕获样本 id，无法重放")
            return
        checks = [key for key in CHECK_ORDER if self._checks[key].isChecked()]
        if not checks:
            self._status.setText("至少选择一项检查")
            return
        budget = self._max_requests.value()
        self._busy = True
        self._btn_scan_selected.setEnabled(False)
        self._btn_scan_all.setEnabled(False)
        self._status.setText(f"扫描 {len(ids)} 个接口（请求预算 {budget}）…")
        target = self._queue = queue.Queue()
        session = self._session
        package = self._package

        def worker() -> None:
            try:
                result = session.api_scan(
                    ids=ids,
                    checks=checks,
                    max_requests=budget,
                    timeout=12.0,
                    package=package,
                )
            except Exception as exc:  # noqa: BLE001 - reported in the dialog
                result = {"ok": False, "error": str(exc)}
            target.put(result)

        threading.Thread(target=worker, name="badger-api-scan", daemon=True).start()

    def _poll_scan(self) -> None:
        if self._closed:
            return
        try:
            result = self._queue.get_nowait()
        except queue.Empty:
            return
        self._busy = False
        self._btn_scan_selected.setEnabled(True)
        self._btn_scan_all.setEnabled(True)
        if not result.get("ok", False):
            message = str(result.get("error", "扫描失败"))
            self._status.setText(f"扫描失败: {message}")
            self._notify("error", f"服务端扫描失败: {message}")
            return
        self._render_findings(result)
        summary = result.get("summary", {})
        text = (
            f"完成：{summary.get('total', 0)} 个发现"
            f"（高 {summary.get('high', 0)} / 中 {summary.get('medium', 0)}）"
            f" · {result.get('requests', 0)} 次请求"
        )
        if result.get("truncated"):
            text += " · 达到预算被截断"
        path = str(result.get("path", ""))
        if path:
            text += f" · 已保存 {os.path.basename(path)}"
        self._status.setText(text)
        self._notify(
            "warning" if summary.get("total") else "success",
            text + (f"（{path}）" if path else ""),
        )
        self._refresh_surface()

    def _render_findings(self, result: dict) -> None:
        self._findings = [item for item in result.get("findings", []) if isinstance(item, dict)]
        self._findings_table.setRowCount(0)
        theme = THEMES.get(getattr(self.parent(), "_theme_name", ""), THEMES["dark"])
        colors = {
            "high": theme.get("error", "#f87171"),
            "medium": theme.get("warning", "#fbbf24"),
            "low": theme.get("accent_text", "#60a5fa"),
            "info": theme.get("text3", "#94a3b8"),
        }
        for finding in self._findings:
            row = self._findings_table.rowCount()
            self._findings_table.insertRow(row)
            severity = str(finding.get("severity", "info"))
            values = (
                severity.upper(),
                finding.get("check", ""),
                finding.get("title", ""),
                finding.get("endpoint", ""),
                finding.get("evidence", ""),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, finding)
                    item.setForeground(QBrush(QColor(colors.get(severity, colors["info"]))))
                self._findings_table.setItem(row, column, item)
        self._findings_table.resizeColumnToContents(0)

    def _show_finding(self, row: int) -> None:
        item = self._findings_table.item(row, 0)
        finding = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(finding, dict):
            return
        request = json.dumps(finding.get("request", {}), ensure_ascii=False, indent=2)
        response = json.dumps(finding.get("response", {}), ensure_ascii=False, indent=2)
        text = (
            f"{finding.get('title', '')}\n"
            f"级别: {finding.get('severity', '')} · 检查: {finding.get('check', '')}\n"
            f"端点: {finding.get('endpoint', '')}\n\n"
            f"证据:\n{finding.get('evidence', '')}\n\n"
            f"建议:\n{finding.get('recommendation', '')}\n\n"
            f"请求:\n{request}\n\n响应:\n{response}"
        )
        dialog = QDialog(self)
        dialog.setWindowTitle(str(finding.get("title", "发现详情")))
        dialog.resize(900, 700)
        layout = QVBoxLayout(dialog)
        view = QPlainTextEdit()
        view.setReadOnly(True)
        view.setFont(mono_font())
        view.setPlainText(text)
        layout.addWidget(view, 1)
        copy = make_button("复制详情", lambda: QApplication.clipboard().setText(text))
        layout.addWidget(copy)
        dialog.exec()

    def _notify(self, level: str, message: str) -> None:
        app = self.parent()
        if hasattr(app, "_log_add"):
            app._log_add(level, message, "API")

    def closeEvent(self, event) -> None:
        self._closed = True
        self._timer.stop()
        super().closeEvent(event)


class App(QMainWindow):
    def __init__(self):
        super().__init__()
        install_i18n()
        self._cfg = load_config()
        set_language(self._cfg.get("language", "zh"))
        save_config(self._cfg)
        configure_fonts(
            self._cfg.get("font_ui", ""),
            self._cfg.get("font_mono", ""),
            self._cfg.get("font_ui_size", 9),
            self._cfg.get("font_mono_size", 9),
        )
        QApplication.instance().setFont(ui_font())
        self._theme_name = self._cfg.get("theme", "dark")
        if self._theme_name not in THEMES:
            self._theme_name = "dark"

        self.setWindowTitle("Badger · Android 安全调试")
        icon_path = os.path.join(RESOURCE_DIR, "icon.ico")
        if not os.path.isfile(icon_path):
            icon_path = os.path.join(RESOURCE_DIR, "icon.svg")
        if os.path.exists(icon_path):
            self.setWindowIcon(QIcon(icon_path))
        self.resize(1220, 780)
        self.setMinimumSize(1000, 620)

        self._q: "queue.Queue[dict]" = queue.Queue()
        self._frida = FridaManager(self._q.put)
        self._adb = Adb(self._cfg.get("adb_path", ""), self._cfg.get("device_serial", ""))
        self._devices = []
        self._last_device_sig = None
        self._last_frida_msg = ""
        self._last_devices_error = ""
        self._last_adb_error = ""
        self._adb_seen = False
        self._packages: list[PackageInfo] = []
        self._serial = ""
        self._device_online = False
        self._device_summary: dict = {}
        self._emulator_process = None
        self._emulator_avd = ""
        self._emulator_serial = ""
        self._pending_emulator_serial = ""
        self._last_cleaned_emulators = ()
        self._emulator_log_path = os.path.join(ANALYSIS_DIR, "emulator.log")
        self._mcp_proc = None
        self._adbspy_cmd_proc = None
        self._adbspy_term_proc = None
        self._adbspy_file_proc = None
        self._adbspy_edit_proc = None
        self._adbspy_edit_temp = ""
        self._adbspy_edit_dialog = None
        self._adbspy_path = "/sdcard"
        self._adbspy_active_serial = ""
        self._adbspy_term_serial = ""
        self._adbspy_term_pending = b""
        self._mcp_http_url = ""
        self._mcp_log_path = os.path.join(ANALYSIS_DIR, "mcp_server.log")
        self._mcp_activity_path = mcp_log_path()
        self._mcp_start_generation = 0
        self._mcp_console_offset = 0
        self._mcp_console_pending = ""
        self._session_active = False
        self._session_info = {}
        self._stop_requested = False
        self._current_pid = None
        self._foreground = ""

        self._busy: set[str] = set()
        self._hooks: list[HookInfo] = []
        self._auto_hooks = set(self._cfg.get("auto_hooks", []))
        self._injected: set[str] = set()
        self._hook_rows = {}
        self._hooks_loading = False

        self._captures: list[dict] = []
        self._api_session: AutomationSession | None = None
        self._proxy_running = False
        self._shutdown_done = False
        self._capture_selected = -1
        self._crypto_events: list[dict] = []
        self._crypto_cache: dict[int, str] = {}
        self._analysis_result: AnalysisResult | None = None
        self._analysis_cancel = threading.Event()
        self._analysis_target = ""
        self._analysis_apks: list[str] = []
        self._findings: list[Finding] = []

        self._logcat_stop = threading.Event()
        self._logcat_thread = None
        self._logcat_proc = {}

        self._editor_path = ""
        self._editor_dirty = False
        self._rebuilding_hooks = False

        os.makedirs(ANALYSIS_DIR, exist_ok=True)
        os.makedirs(HOOK_DIR, exist_ok=True)
        self._build()
        self.setStyleSheet(build_qss(self._theme_name))
        self._show("control")
        self._refresh_hooks()
        self._refresh_editor_files()
        self._update_theme_label()
        self._prime_mcp_console()

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(80)

        if self._cfg.get("adb_path"):
            self._adb_path_ent.setText(self._cfg["adb_path"])
        self._update_buttons()
        retranslate_all()
        self._refresh_devices()

        self._device_timer = QTimer(self)
        self._device_timer.timeout.connect(self._poll_devices)
        self._device_timer.start(3000)

    # ──────────────────────────────────────────────────────────────
    # Layout
    # ──────────────────────────────────────────────────────────────

    def _build(self) -> None:
        self._page_map = {}
        central = QWidget()
        central.setObjectName("central")
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self._build_sidebar())

        divider = QFrame()
        divider.setObjectName("vline")
        divider.setFixedWidth(1)
        divider.setStyleSheet(f"background:{THEMES[self._theme_name]['border']};")
        root.addWidget(divider)

        right = QWidget()
        right_lay = QVBoxLayout(right)
        right_lay.setContentsMargins(0, 0, 0, 0)
        right_lay.setSpacing(0)

        header = QWidget()
        header.setObjectName("header")
        header.setFixedHeight(66)
        header_lay = QHBoxLayout(header)
        header_lay.setContentsMargins(26, 0, 26, 0)
        header_lay.setSpacing(10)
        title_box = QVBoxLayout()
        title_box.setSpacing(0)
        self._page_title = QLabel("")
        self._page_title.setObjectName("page_title")
        self._page_sub = QLabel("")
        self._page_sub.setObjectName("page_sub")
        title_box.addWidget(self._page_title)
        title_box.addWidget(self._page_sub)
        header_lay.addLayout(title_box)
        header_lay.addStretch()
        right_lay.addWidget(header)

        line = QFrame()
        line.setObjectName("hline")
        line.setFixedHeight(1)
        right_lay.addWidget(line)

        self._stack = AnimatedStackedWidget()
        right_lay.addWidget(self._stack, 1)
        root.addWidget(right, 1)

        self._build_control()
        self._build_certs()
        self._build_apps()
        self._build_hooks()
        self._build_editor()
        self._build_capture()
        self._build_adbspy()
        self._build_analysis()
        self._build_auto()
        self._build_logcat()
        self._build_logs()
        self._build_mcp_log()

    def _build_sidebar(self) -> QFrame:
        c = THEMES[self._theme_name]
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(188)
        lay = QVBoxLayout(sidebar)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        head = QWidget()
        head_lay = QVBoxLayout(head)
        head_lay.setContentsMargins(18, 22, 18, 16)
        head_lay.setSpacing(2)
        logo_row = QHBoxLayout()
        logo_row.setSpacing(8)
        logo = QLabel("B")
        logo.setFixedSize(28, 28)
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo.setStyleSheet(
            f"background:{c['accent']}; color:{c['accent_fg']}; border-radius:7px; "
            f"font-weight:800; font-size:{max(9, self._cfg.get('font_ui_size', 9))}pt;"
        )
        logo_row.addWidget(logo)
        name = QLabel("Badger")
        name.setObjectName("sb_logo")
        logo_row.addWidget(name)
        logo_row.addStretch()
        head_lay.addLayout(logo_row)
        sub = QLabel("Android App Security Lab")
        sub.setProperty("class", "sb_sub")
        head_lay.addWidget(sub)
        lay.addWidget(head)

        nav = QWidget()
        nav_lay = QVBoxLayout(nav)
        nav_lay.setContentsMargins(8, 6, 8, 6)
        nav_lay.setSpacing(2)
        self._nav_rows = {}
        for page_id, symbol, text in MENU:
            row = QFrame()
            row.setProperty("class", "sb_item")
            row.setCursor(Qt.CursorShape.PointingHandCursor)
            row_lay = QHBoxLayout(row)
            row_lay.setContentsMargins(11, 0, 8, 0)
            row_lay.setSpacing(9)
            icon = QLabel(symbol)
            icon.setProperty("class", "sb_icon")
            icon.setFont(ui_font(3))
            name = QLabel(text)
            name.setProperty("class", "sb_name")
            name.setFont(ui_font(0))
            row_lay.addWidget(icon)
            row_lay.addWidget(name, 1)
            row.setFixedHeight(38)
            row.mousePressEvent = lambda event, pid=page_id: self._show(pid)
            nav_lay.addWidget(row)
            self._nav_rows[page_id] = row
        nav_lay.addStretch()
        lay.addWidget(nav, 1)

        foot = QWidget()
        foot_lay = QVBoxLayout(foot)
        foot_lay.setContentsMargins(14, 6, 14, 14)
        foot_lay.setSpacing(4)
        self._sb_device = QLabel("未连接设备")
        self._sb_device.setProperty("class", "sb_foot")
        self._sb_device.setWordWrap(True)
        foot_lay.addWidget(self._sb_device)
        self._sb_package = QLabel("未选择应用")
        self._sb_package.setProperty("class", "sb_foot")
        self._sb_package.setWordWrap(True)
        foot_lay.addWidget(self._sb_package)
        self._sb_status = QLabel("● 空闲")
        self._sb_status.setProperty("class", "sb_foot")
        foot_lay.addWidget(self._sb_status)

        self._language_combo = QComboBox()
        self._language_combo.setFixedHeight(26)
        for code, name in LANGUAGES:
            self._language_combo.addItem(name, code)
        index = self._language_combo.findData(ui_language())
        self._language_combo.setCurrentIndex(index if index >= 0 else 0)
        self._language_combo.setToolTip("界面语言")
        self._language_combo.currentIndexChanged.connect(self._language_changed)
        foot_lay.addWidget(self._language_combo)

        self._theme_label = QLabel("")
        self._theme_label.setProperty("class", "sb_foot")
        self._theme_label.setAlignment(Qt.AlignmentFlag.AlignLeft)
        self._theme_label.setCursor(Qt.CursorShape.PointingHandCursor)
        self._theme_label.mousePressEvent = lambda event: self._toggle_theme()
        foot_lay.addWidget(self._theme_label)

        version = QLabel(f"v{APP_VERSION} · 仅限授权测试")
        version.setProperty("class", "sb_foot")
        foot_lay.addWidget(version)
        authors = QLabel("by 24 & 0xAmoxicillin")
        authors.setProperty("class", "sb_foot")
        authors.setToolTip("24-2021 & 0xAmoxicillin · https://github.com/0xAmoxicillin")
        foot_lay.addWidget(authors)
        self._authors_label = authors
        lay.addWidget(foot)
        return sidebar

    def _show(self, page_id: str) -> None:
        index = self._page_map.get(page_id)
        if index is None:
            return
        self._stack.setCurrentIndexAnimated(index)
        for pid, row in self._nav_rows.items():
            row.setProperty("active", "true" if pid == page_id else "false")
            row.style().unpolish(row)
            row.style().polish(row)
        titles = {
            "control": ("控制台", "连接设备、启动 Frida、管理调试会话"),
            "certs": ("证书安装", "把 Burp / Yakit 的 CA 安装到 Android 系统信任库"),
            "apps": ("应用管理", "列出已安装应用，启动/停止并定位 APK"),
            "hook": ("Hook 脚本", "选择脚本注入，或设置启动时自动注入"),
            "editor": ("脚本编辑器", "编写并即时运行自定义 Frida JavaScript"),
            "capture": ("API 捕获", "查看 OkHttp / HttpURLConnection 请求与响应"),
            "adbspy": ("ADBSpy", "本机 adb 直连：命令终端、交互式终端与文件管理"),
            "analysis": ("APK 分析", "拉取 APK、jadx 反编译、敏感信息扫描"),
            "auto": ("AI 自动化", "MCP 工具服务、AVD 模拟器与应用安装"),
            "logcat": ("Logcat", "按 PID / Tag / 级别过滤系统日志"),
            "logs": ("运行日志", "Badger 运行日志与脚本输出"),
            "mcp": ("MCP 日志", "AI 调用 MCP 工具的握手、参数与结果，stdio 与 HTTP 都写入"),
        }
        title, subtitle = titles.get(page_id, ("", ""))
        self._page_title.setText(title)
        self._page_sub.setText(subtitle)
        self._page_id = page_id
        if page_id == "adbspy":
            self._adbspy_sync_devices()
            self._adbspy_tab_changed(self._adbspy_tabs.currentIndex())
            self._adbspy_update()

    # ──────────────────────────────────────────────────────────────
    # Control
    # ──────────────────────────────────────────────────────────────

    def _build_control(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        card = make_card()
        card_lay = QVBoxLayout(card)
        card_lay.setContentsMargins(16, 12, 16, 12)
        card_lay.setSpacing(8)
        card_lay.addWidget(make_label("设备与工具", bold=True))

        row1 = QHBoxLayout()
        row1.setSpacing(8)
        row1.addWidget(make_label("ADB", cls="muted"))
        self._adb_path_ent = make_entry("adb 可执行文件路径（留空自动检测）")
        self._adb_path_ent.setText(self._cfg.get("adb_path", ""))
        self._adb_path_ent.textChanged.connect(self._config_dirty)
        row1.addWidget(self._adb_path_ent, 1)
        row1.addWidget(make_button("自动检测", self._detect_adb))
        row1.addWidget(make_button("刷新设备", lambda: self._refresh_devices(persist=True), cls="primary"))
        card_lay.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(8)
        row2.addWidget(make_label("设备", cls="muted"))
        self._device_combo = QComboBox()
        self._device_combo.setMinimumWidth(280)
        self._device_combo.currentIndexChanged.connect(self._device_changed)
        row2.addWidget(self._device_combo, 1)
        self._device_info_lbl = make_label("尚未检测设备", cls="muted")
        row2.addWidget(self._device_info_lbl, 2)
        card_lay.addLayout(row2)

        row_connect = QHBoxLayout()
        row_connect.setSpacing(8)
        row_connect.addWidget(make_label("ADB 地址", cls="muted"))
        self._adb_connect_ent = make_entry("主机:端口，例如 127.0.0.1:7555")
        self._adb_connect_ent.setText(self._cfg.get("adb_connect_addr", ""))
        row_connect.addWidget(self._adb_connect_ent, 1)
        self._btn_adb_connect = make_button(
            "连接 ADB", self._connect_adb_from_control, cls="primary"
        )
        row_connect.addWidget(self._btn_adb_connect)
        row_connect.addWidget(make_label("模拟器 / 无线调试", cls="muted"))
        card_lay.addLayout(row_connect)
        lay.addWidget(card)

        target = make_card()
        target_lay = QVBoxLayout(target)
        target_lay.setContentsMargins(16, 12, 16, 12)
        target_lay.setSpacing(8)
        target_lay.addWidget(make_label("调试目标", bold=True))

        row3 = QHBoxLayout()
        row3.setSpacing(8)
        row3.addWidget(make_label("包名", cls="muted"))
        self._package_combo = QComboBox()
        self._package_combo.setEditable(True)
        self._package_combo.setMinimumWidth(320)
        self._package_combo.setCurrentText(self._cfg.get("last_package", ""))
        self._package_combo.currentTextChanged.connect(self._package_changed)
        row3.addWidget(self._package_combo, 1)
        self._btn_load_packages = make_button(
            "从设备加载", lambda: self._load_packages(force=True)
        )
        row3.addWidget(self._btn_load_packages)
        row3.addWidget(make_button("选择应用", lambda: self._show("apps")))
        target_lay.addLayout(row3)

        row4 = QHBoxLayout()
        row4.setSpacing(8)
        row4.addWidget(make_label("模式", cls="muted"))
        self._mode_combo = QComboBox()
        self._mode_combo.addItems(["Spawn（启动并注入）", "Attach（附加运行中进程）"])
        self._mode_combo.setCurrentIndex(0 if self._cfg.get("spawn_mode", True) else 1)
        self._mode_combo.currentIndexChanged.connect(self._mode_changed)
        row4.addWidget(self._mode_combo)
        row4.addSpacing(12)
        self._auto_hint = make_label("自动注入: 0 个脚本", cls="muted")
        row4.addWidget(self._auto_hint)
        self._btn_pick_hooks = make_button("选择注入脚本", self._open_hook_picker)
        self._btn_pick_hooks.setToolTip(
            "跳转到 Hook 脚本页；模拟器启动闪退时优先查看「模拟器 ABI 兼容（SecNeo）」"
        )
        row4.addWidget(self._btn_pick_hooks)
        row4.addStretch()
        self._btn_start = make_button("▶  启动调试", self._start_session, cls="primary")
        self._btn_start.setFont(ui_font(1, QFont.Weight.DemiBold))
        row4.addWidget(self._btn_start)
        self._btn_stop = make_button("■  停止会话", self._stop_session, cls="danger")
        self._btn_stop.setEnabled(False)
        row4.addWidget(self._btn_stop)
        target_lay.addLayout(row4)
        lay.addWidget(target)

        status = make_card()
        status_lay = QVBoxLayout(status)
        status_lay.setContentsMargins(16, 12, 16, 12)
        status_lay.setSpacing(6)
        status_lay.addWidget(make_label("会话状态", bold=True))
        self._dots = {}
        self._status_rows = {}
        for key, title in [("adb", "ADB 设备"), ("frida", "Frida 连接"), ("app", "应用会话")]:
            row = QHBoxLayout()
            dot = StatusDot(self._theme_name)
            row.addWidget(dot)
            label = make_label(f"{title}: 未连接", cls="muted")
            row.addWidget(label)
            row.addStretch()
            status_lay.addLayout(row)
            self._dots[key] = dot
            self._status_rows[key] = label
        self._session_detail = make_label("", cls="muted", mono=True)
        status_lay.addWidget(self._session_detail)
        tool_row = QHBoxLayout()
        tool_row.addStretch()
        self._btn_install_cert = make_button("安装证书", self._install_ca_certificate)
        self._btn_install_cert.setToolTip(
            "选择 Burp / Yakit 等导出的 PEM、CRT、CER 或 DER 证书，自动安装到系统信任库"
        )
        tool_row.addWidget(self._btn_install_cert)
        self._btn_frida_server = make_button(
            "推送并启动 frida-server", self._deploy_frida_server
        )
        tool_row.addWidget(self._btn_frida_server)
        status_lay.addLayout(tool_row)
        lay.addWidget(status)

        tips = make_card()
        tips_lay = QVBoxLayout(tips)
        tips_lay.setContentsMargins(16, 12, 16, 12)
        tips_lay.setSpacing(6)
        tips_lay.addWidget(make_label("Android 调试提示", bold=True))
        for text in [
            "1. 启动调试会自动检查并部署 frida-server；无 root 设备需改用 frida-gadget。",
            "2. Spawn 模式会先挂起应用、注入脚本、再恢复，适合绕过启动时的检测。",
            "3. Attach 模式要求目标应用已在运行；部分应用会主动阻止 ptrace。",
            "4. SSL 绕过仅对本地校验有效，服务端证书校验无法绕过。",
            "5. 安装证书支持 Burp/Yakit 的 PEM、CRT、CER、DER；Android 14+ 会同时挂载 APEX 证书库。",
        ]:
            label = make_label("• " + text, cls="muted")
            label.setWordWrap(True)
            tips_lay.addWidget(label)
        lay.addWidget(tips)
        lay.addStretch()

        self._stack.addWidget(page)
        self._page_map = getattr(self, "_page_map", {})
        self._page_map["control"] = self._stack.count() - 1

    def _build_certs(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        install = make_card()
        install_lay = QVBoxLayout(install)
        install_lay.setContentsMargins(16, 12, 16, 12)
        install_lay.setSpacing(8)
        install_lay.addWidget(make_label("安装 CA 证书", bold=True))
        intro = make_label(
            "选择 Burp Suite / Yakit 导出的 PEM、CRT、CER 或 DER 证书。"
            "Badger 会推送到当前设备，并装入系统信任库；支持包含多张证书的 PEM 包。",
            cls="muted",
        )
        intro.setWordWrap(True)
        install_lay.addWidget(intro)

        action = QHBoxLayout()
        action.setSpacing(8)
        self._cert_page_status = make_label("请先在控制台连接在线设备。", cls="muted")
        self._cert_page_status.setWordWrap(True)
        action.addWidget(self._cert_page_status, 1)
        self._btn_install_cert_page = make_button(
            "选择证书并安装", self._install_ca_certificate, cls="primary"
        )
        self._btn_install_cert_page.setToolTip(
            "选择 Burp / Yakit 等导出的 PEM、CRT、CER 或 DER 证书，自动安装到系统信任库"
        )
        action.addWidget(self._btn_install_cert_page)
        install_lay.addLayout(action)
        lay.addWidget(install)

        notes = make_card()
        notes_lay = QVBoxLayout(notes)
        notes_lay.setContentsMargins(16, 12, 16, 12)
        notes_lay.setSpacing(6)
        notes_lay.addWidget(make_label("证书从哪里来", bold=True))
        for text in [
            "Burp Suite：Proxy → Options → Import/Export CA certificate → Export → Certificate in DER format。",
            "Yakit：在 MITM 交互劫持端下载或导出 CA 证书，通常为 PEM / CRT。",
            "Android 14+ 的系统证书库位于 APEX；有 root 时会同时挂载 /system 与 /apex 两个路径。",
            "无 root 设备只能写入用户证书库，targetSdk >= 24 的应用可能不信任；优先使用带 root 的模拟器。",
            "安装后重启目标 App 生效；模拟器重启后挂载失效，需要重新安装。",
            "Android 会在进程启动时缓存信任锚；已运行的应用（包括 Chrome）必须先强制停止再启动。",
            "代理运行中安装的证书会与 Badger 代理 CA 合并，停止代理不会删除手动安装的证书。",
        ]:
            label = make_label("• " + text, cls="muted")
            label.setWordWrap(True)
            notes_lay.addWidget(label)
        lay.addWidget(notes)
        lay.addStretch()

        self._stack.addWidget(page)
        self._page_map = getattr(self, "_page_map", {})
        self._page_map["certs"] = self._stack.count() - 1

    # ── small controls used by control page ─────────────────────────

    def _detect_adb(self) -> None:
        current = self._adb_path_ent.text().strip()
        path = find_adb(current)
        if path:
            changed = os.path.normcase(path) != os.path.normcase(current)
            if changed:
                self._adb_path_ent.setText(path)
            if changed or not self._adb_seen:
                self._log_add("success", f"已找到 adb: {path}", "ADB")
            self._adb_seen = True
            self._last_adb_error = ""
            self._refresh_devices(persist=True)
            return

        self._adb_seen = False
        message = "未找到 adb。请安装 Android platform-tools，并填写 adb.exe/adb 的完整路径。"
        self._set_status("adb", False, "ADB 设备: 未找到 adb")
        self._device_info_lbl.setText("未找到 adb")
        if message != self._last_adb_error:
            self._last_adb_error = message
            self._log_add("error", message, "ADB")

    def _mode_changed(self, index: int = -1) -> None:
        self._cfg["spawn_mode"] = self._mode_combo.currentIndex() == 0
        self._save_cfg()

    def _package_changed(self, text: str) -> None:
        self._cfg["last_package"] = text.strip()
        self._save_cfg()
        self._sb_package.setText(text.strip() or "未选择应用")
        if hasattr(self, "_analysis_package"):
            self._analysis_package.setCurrentText(text.strip())
        if hasattr(self, "_auto_package"):
            self._auto_package.setText(text.strip())

    def _config_dirty(self) -> None:
        self._cfg["adb_path"] = self._adb_path_ent.text().strip()
        self._save_cfg()

    def _save_cfg(self) -> None:
        self._cfg["theme"] = self._theme_name
        self._cfg["language"] = ui_language()
        self._cfg["auto_hooks"] = sorted(self._auto_hooks)
        save_config(self._cfg)

    def _toggle_theme(self) -> None:
        self._theme_name = "light" if self._theme_name == "dark" else "dark"
        self._cfg["theme"] = self._theme_name
        self.setStyleSheet(build_qss(self._theme_name))
        for view in self._log_views():
            view.set_theme(self._theme_name)
        term = getattr(self, "_adbspy_term_view", None)
        if term is not None:
            term.set_theme(self._theme_name)
        self._update_theme_label()
        self._update_status_colors()
        self._update_sidebar_colors()
        self._save_cfg()

    def _update_theme_label(self) -> None:
        self._theme_label.setText("◐  切换到浅色" if self._theme_name == "dark" else "◑  切换到深色")

    def _language_changed(self, index: int) -> None:
        code = self._language_combo.itemData(index)
        if not code or code == ui_language():
            return
        set_language(str(code))
        self._cfg["language"] = str(code)
        self._save_cfg()
        retranslate_all()
        app = QApplication.instance()
        if app is not None:
            app.setApplicationDisplayName(tr("Badger · Android 安全调试"))
        self._show(self._page_id or "control")
        self._update_theme_label()

    def _update_sidebar_colors(self) -> None:
        self._theme_label.setStyleSheet(f"color:{THEMES[self._theme_name]['text3']};")

    def _log_views(self):
        views = []
        for name in ("_log_view", "_logcat_view", "_analysis_log", "_mcp_console"):
            view = getattr(self, name, None)
            if isinstance(view, LogView):
                views.append(view)
        return views

    def _update_status_colors(self) -> None:
        c = THEMES[self._theme_name]
        states = getattr(self, "_status_states", {})
        for key, dot in self._dots.items():
            ok = states.get(key)
            dot.set_color(c["success"] if ok else (c["text4"] if ok is None else c["error"]))

    # ──────────────────────────────────────────────────────────────
    # Applications
    # ──────────────────────────────────────────────────────────────

    def _build_apps(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        card = make_card()
        card_lay = QVBoxLayout(card)
        card_lay.setContentsMargins(16, 12, 16, 12)
        card_lay.setSpacing(8)

        top = QHBoxLayout()
        top.setSpacing(8)
        top.addWidget(make_label("筛选", cls="muted"))
        self._app_filter = make_entry("包名关键字")
        self._app_filter.setMaximumWidth(260)
        self._app_filter.textChanged.connect(lambda _: self._render_apps())
        top.addWidget(self._app_filter)
        self._app_system_cb = QCheckBox("包含系统应用")
        self._app_system_cb.toggled.connect(lambda _: self._load_packages(force=True))
        top.addWidget(self._app_system_cb)
        self._app_count = make_label("0 个应用", cls="muted")
        top.addWidget(self._app_count)
        top.addStretch()
        self._btn_refresh_apps = make_button(
            "刷新列表", lambda: self._load_packages(force=True), cls="primary"
        )
        top.addWidget(self._btn_refresh_apps)
        card_lay.addLayout(top)

        self._app_table = QTableWidget(0, 6)
        self._app_table.setHorizontalHeaderLabels(
            ["包名", "版本", "类型", "首次安装", "最近更新", "APK 路径"]
        )
        self._app_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._app_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._app_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._app_table.setShowGrid(False)
        self._app_table.setAlternatingRowColors(True)
        self._app_table.verticalHeader().setVisible(False)
        self._app_table.verticalHeader().setDefaultSectionSize(28)
        self._app_table.setSortingEnabled(True)
        header = self._app_table.horizontalHeader()
        header.setSortIndicator(0, Qt.SortOrder.AscendingOrder)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        header.setToolTip("点击任意列标题排序；再次点击切换升序/降序")
        self._app_table.itemSelectionChanged.connect(self._app_selection_changed)
        self._app_table.itemDoubleClicked.connect(lambda item: self._use_app_row(item.row()))
        card_lay.addWidget(self._app_table, 1)

        bottom = QHBoxLayout()
        bottom.setSpacing(8)
        self._btn_app_launch = make_button("▶ 启动", self._launch_app)
        bottom.addWidget(self._btn_app_launch)
        self._btn_app_stop = make_button("■ 强制停止", self._force_stop_app)
        bottom.addWidget(self._btn_app_stop)
        bottom.addWidget(make_button("◈ 填入调试目标", self._use_app_row_current, cls="primary"))
        bottom.addWidget(make_button("◆ 拉取 APK", self._app_to_analysis))
        bottom.addWidget(make_button("⧉ 复制包名", self._copy_package))
        bottom.addStretch()
        self._app_hint = make_label("双击应用可直接填入调试目标", cls="muted")
        bottom.addWidget(self._app_hint)
        card_lay.addLayout(bottom)
        lay.addWidget(card, 1)

        self._stack.addWidget(page)
        self._page_map["apps"] = self._stack.count() - 1

    # ──────────────────────────────────────────────────────────────
    # Hook scripts
    # ──────────────────────────────────────────────────────────────

    def _build_hooks(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        card = make_card()
        card_lay = QVBoxLayout(card)
        card_lay.setContentsMargins(16, 12, 16, 12)
        card_lay.setSpacing(8)
        head = QHBoxLayout()
        head.addWidget(make_label("内置与自定义脚本", bold=True))
        head.addSpacing(8)
        self._hook_summary = make_label("0 个脚本", cls="muted")
        head.addWidget(self._hook_summary)
        head.addSpacing(8)
        self._btn_select_all_hooks = make_button("全选", self._select_all_hooks)
        self._btn_select_all_hooks.setToolTip("勾选所有脚本的“自动”注入")
        head.addWidget(self._btn_select_all_hooks)
        self._btn_select_none_hooks = make_button("全不选", self._select_none_hooks)
        self._btn_select_none_hooks.setToolTip("取消所有脚本的“自动”注入")
        head.addWidget(self._btn_select_none_hooks)
        head.addStretch()
        head.addWidget(make_button("刷新", self._refresh_hooks))
        head.addWidget(make_button("打开脚本目录", lambda: self._open_dir(HOOK_DIR)))
        card_lay.addLayout(head)

        self._hook_table = QTableWidget(0, 5)
        self._hook_table.setHorizontalHeaderLabels(["自动", "脚本", "分类", "说明", "状态"])
        self._hook_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._hook_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._hook_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._hook_table.setShowGrid(False)
        self._hook_table.setAlternatingRowColors(True)
        self._hook_table.verticalHeader().setVisible(False)
        self._hook_table.verticalHeader().setDefaultSectionSize(30)
        header = self._hook_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self._hook_table.setColumnWidth(0, 64)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self._hook_table.itemChanged.connect(self._hook_item_changed)
        self._hook_table.itemDoubleClicked.connect(self._edit_hook_row)
        # The native check indicator only reacts inside its tiny rect, so a
        # click elsewhere in the "自动" cell felt dead.  Handle the whole cell
        # ourselves and swallow the mouse events to avoid a double toggle.
        self._hook_table.viewport().installEventFilter(self)
        card_lay.addWidget(self._hook_table, 1)

        bottom = QHBoxLayout()
        bottom.setSpacing(8)
        bottom.addWidget(make_button("注入选中", self._inject_selected, cls="primary"))
        bottom.addWidget(make_button("卸载选中", self._unload_selected))
        bottom.addWidget(make_button("全部注入", self._inject_all))
        bottom.addWidget(make_button("编辑脚本", self._edit_selected_hook))
        bottom.addStretch()
        hint = make_label("勾选“自动”后，在控制台启动会话时会自动加载", cls="muted")
        bottom.addWidget(hint)
        card_lay.addLayout(bottom)
        lay.addWidget(card, 1)

        self._stack.addWidget(page)
        self._page_map["hook"] = self._stack.count() - 1

    # ──────────────────────────────────────────────────────────────
    # Script editor
    # ──────────────────────────────────────────────────────────────

    def _build_editor(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        bar = make_card()
        bar_lay = QHBoxLayout(bar)
        bar_lay.setContentsMargins(14, 10, 14, 10)
        bar_lay.setSpacing(8)
        bar_lay.addWidget(make_label("脚本", cls="muted"))
        self._editor_combo = QComboBox()
        self._editor_combo.setMinimumWidth(260)
        self._editor_combo.currentIndexChanged.connect(self._editor_changed)
        bar_lay.addWidget(self._editor_combo)
        self._editor_state = make_label("", cls="muted")
        bar_lay.addWidget(self._editor_state)
        bar_lay.addStretch()
        bar_lay.addWidget(make_button("新建", self._editor_new))
        bar_lay.addWidget(make_button("保存", self._editor_save, cls="primary"))
        bar_lay.addWidget(make_button("另存为", self._editor_save_as))
        bar_lay.addWidget(make_button("▶ 运行", self._editor_run))
        bar_lay.addWidget(make_button("打开目录", lambda: self._open_dir(HOOK_DIR)))
        lay.addWidget(bar)

        self._editor = QPlainTextEdit()
        self._editor.setFont(mono_font(1))
        self._editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._editor.setTabStopDistance(self._editor.fontMetrics().horizontalAdvance(" ") * 4)
        self._editor.textChanged.connect(self._editor_text_changed)
        self._save_shortcut = QShortcut(QKeySequence(QKeySequence.StandardKey.Save), self._editor)
        self._save_shortcut.activated.connect(self._editor_save)
        lay.addWidget(self._editor, 1)

        foot = QHBoxLayout()
        self._editor_hint = make_label("", cls="muted")
        foot.addWidget(self._editor_hint)
        foot.addStretch()
        foot.addWidget(make_label("Ctrl+S 保存到当前文件", cls="muted"))
        lay.addLayout(foot)

        self._stack.addWidget(page)
        self._page_map["editor"] = self._stack.count() - 1

    # ──────────────────────────────────────────────────────────────
    # HTTP / API capture
    # ──────────────────────────────────────────────────────────────

    def _build_capture(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        bar = make_card()
        bar_outer = QVBoxLayout(bar)
        bar_outer.setContentsMargins(14, 8, 14, 8)
        bar_outer.setSpacing(6)
        bar_lay = QHBoxLayout()
        bar_lay.setContentsMargins(0, 0, 0, 0)
        bar_lay.setSpacing(8)
        bar_lay.addWidget(make_label("筛选", cls="muted"))
        self._capture_filter = make_entry("URL / 方法 / 来源")
        self._capture_filter.setMaximumWidth(280)
        self._capture_filter.textChanged.connect(lambda _: self._render_captures())
        bar_lay.addWidget(self._capture_filter)
        self._capture_count = make_label("0 条", cls="muted")
        bar_lay.addWidget(self._capture_count)
        bar_lay.addStretch()
        bar_lay.addWidget(make_label("代理端口", cls="muted"))
        self._proxy_port = make_entry("8899")
        self._proxy_port.setText(str(self._cfg.get("proxy_port", 8899)))
        self._proxy_port.setMaximumWidth(64)
        bar_lay.addWidget(self._proxy_port)
        self._btn_proxy_toggle = make_button("开始代理", self._toggle_proxy, cls="primary")
        self._btn_proxy_toggle.setToolTip("启动本地 MITM 代理并设置设备全局代理")
        bar_lay.addWidget(self._btn_proxy_toggle)
        server_btn = make_button("服务端测试", self._show_server_audit)
        server_btn.setToolTip("汇总捕获接口，并主动检查去鉴权、IDOR、CORS、方法与报错泄露")
        bar_lay.addWidget(server_btn)
        bar_lay.addWidget(make_button("导出 HAR", self._export_proxy_har))
        self._proxy_state = make_label("代理: 未运行", cls="muted")
        bar_lay.addWidget(self._proxy_state)
        bar_lay.addWidget(make_button("复制 cURL", self._copy_curl))
        bar_lay.addWidget(make_button("复制详情", self._copy_capture_detail))
        bar_lay.addWidget(make_button("导出 JSON", self._export_captures))
        bar_lay.addWidget(make_button("清空", self._clear_captures, cls="danger"))
        bar_outer.addLayout(bar_lay)

        upstream_lay = QHBoxLayout()
        upstream_lay.setContentsMargins(0, 0, 0, 0)
        upstream_lay.setSpacing(8)
        self._upstream_proxy_enabled = QCheckBox("二级代理")
        self._upstream_proxy_enabled.setToolTip(
            "把 Badger 解密后的请求转发到 Burp/Yakit 等上游 HTTP 代理；默认关闭"
        )
        self._upstream_proxy_enabled.setChecked(bool(self._cfg.get("upstream_proxy_enabled", False)))
        upstream_lay.addWidget(self._upstream_proxy_enabled)
        upstream_lay.addWidget(make_label("转发到", cls="muted"))
        self._upstream_proxy_host = make_entry("127.0.0.1")
        self._upstream_proxy_host.setText(str(self._cfg.get("upstream_proxy_host", "127.0.0.1")))
        self._upstream_proxy_host.setMaximumWidth(150)
        self._upstream_proxy_host.setToolTip("Burp/Yakit 的 HTTP 代理监听地址")
        upstream_lay.addWidget(self._upstream_proxy_host)
        upstream_lay.addWidget(make_label(":", cls="muted"))
        self._upstream_proxy_port = make_entry("8080")
        self._upstream_proxy_port.setText(str(self._cfg.get("upstream_proxy_port", 8080)))
        self._upstream_proxy_port.setMaximumWidth(64)
        self._upstream_proxy_port.setToolTip("Burp 默认 8080；Yakit 请填其 HTTP 代理端口")
        upstream_lay.addWidget(self._upstream_proxy_port)
        upstream_lay.addWidget(make_label("Burp / Yakit HTTP 代理（默认关闭）", cls="muted"))
        upstream_lay.addStretch()
        bar_outer.addLayout(upstream_lay)
        self._upstream_proxy_enabled.toggled.connect(self._upstream_proxy_toggled)
        self._sync_upstream_proxy_state()
        lay.addWidget(bar)

        cert_bar = make_card()
        cert_lay = QHBoxLayout(cert_bar)
        cert_lay.setContentsMargins(14, 10, 14, 10)
        cert_lay.setSpacing(8)
        cert_lay.addWidget(make_label("代理证书", cls="muted"))
        self._proxy_ca_state = make_label("CA: 未生成", cls="muted")
        cert_lay.addWidget(self._proxy_ca_state)
        self._btn_proxy_ca_install = make_button(
            "生成并安装 CA", self._proxy_ca_install, cls="primary"
        )
        self._btn_proxy_ca_install.setToolTip(
            "生成 Badger 本地 CA 并安装到系统信任库；HTTPS 抓包需要此步骤"
        )
        cert_lay.addWidget(self._btn_proxy_ca_install)
        self._btn_proxy_ca_export = make_button("导出 CA", self._proxy_ca_export)
        self._btn_proxy_ca_export.setToolTip("导出 PEM / CER，可交给其他设备或手动安装")
        cert_lay.addWidget(self._btn_proxy_ca_export)
        cert_lay.addWidget(make_button("导入证书", self._install_ca_certificate))
        cert_lay.addWidget(make_button("证书页", lambda: self._show("certs")))
        cert_lay.addStretch()
        self._proxy_bypass = QCheckBox("注入 SSL 绕过")
        self._proxy_bypass.setToolTip(
            "对控制台所选包名注入 universal_ssl_bypass.js；用于证书锁定（pinning）"
            "或 targetSdk>=24 的用户证书限制，需要 Frida"
        )
        cert_lay.addWidget(self._proxy_bypass)
        lay.addWidget(cert_bar)

        analyze_bar = QHBoxLayout()
        analyze_bar.addWidget(make_label("请求 / 响应分析", bold=True))
        self._capture_crypto_state = make_label(
            "选中请求后自动识别 Base64/hex/JWT 与疑似加密字段；密钥可从 Frida 事件填入",
            cls="muted",
        )
        analyze_bar.addWidget(self._capture_crypto_state)
        analyze_bar.addStretch()
        self._btn_crypto = make_button("解密 / 解码", self._open_crypto_dialog, cls="primary")
        self._btn_crypto.setToolTip("打开解密弹窗：自动分析、逐层解码、AES/DES/RC4/RSA 加解密")
        analyze_bar.addWidget(self._btn_crypto)
        lay.addLayout(analyze_bar)

        split = QSplitter(Qt.Orientation.Vertical)
        self._capture_table = QTableWidget(0, 6)
        self._capture_table.setHorizontalHeaderLabels(["时间", "方法", "URL", "状态", "耗时", "来源"])
        self._capture_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._capture_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._capture_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._capture_table.setShowGrid(False)
        self._capture_table.setAlternatingRowColors(True)
        self._capture_table.verticalHeader().setVisible(False)
        self._capture_table.verticalHeader().setDefaultSectionSize(26)
        header = self._capture_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self._capture_table.itemSelectionChanged.connect(self._capture_selection_changed)
        split.addWidget(self._capture_table)

        self._capture_detail = QPlainTextEdit()
        self._capture_detail.setReadOnly(True)
        self._capture_detail.setFont(mono_font())
        self._capture_detail.setPlaceholderText("选择一条请求查看完整请求包、响应包、头部与 Body")
        split.addWidget(self._capture_detail)
        split.setSizes([280, 420])
        lay.addWidget(split, 1)

        hint = make_label(
            "提示：系统代理只能捕获遵守 HTTP 代理的流量；安装 CA 后 HTTPS 才能解密。"
            "已运行的应用会缓存旧信任库，需强制停止后重启（Chrome 也要重启）。"
            "证书锁定（pinning）的应用需勾选「注入 SSL 绕过」并选择目标包名。"
            "QUIC/HTTP3、原始 socket 不会经过代理。",
            cls="muted",
        )
        hint.setWordWrap(True)
        lay.addWidget(hint)

        self._stack.addWidget(page)
        self._page_map["capture"] = self._stack.count() - 1

    # ──────────────────────────────────────────────────────────────
    # ADBSpy native console
    # ──────────────────────────────────────────────────────────────

    def _build_adbspy(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        card = make_card()
        card_lay = QVBoxLayout(card)
        card_lay.setContentsMargins(16, 12, 16, 12)
        card_lay.setSpacing(8)
        head = QHBoxLayout()
        head.setSpacing(8)
        head.addWidget(make_label("ADBSpy 设备控制台", cls="cardTitle"))
        self._adbspy_badge = make_label("○ 未选择设备", cls="muted")
        head.addWidget(self._adbspy_badge)
        head.addStretch()
        head.addWidget(make_button("刷新设备", self._adbspy_refresh))
        card_lay.addLayout(head)
        card_lay.addWidget(
            make_label(
                "命令终端、交互式终端和文件管理直接运行在 Badger 内，通过本机 adb 执行，"
                "不启动 Web 服务，也不跳转浏览器。",
                cls="muted",
            )
        )

        device_row = QHBoxLayout()
        device_row.setSpacing(8)
        device_row.addWidget(make_label("设备", cls="muted"))
        self._adbspy_device_combo = QComboBox()
        self._adbspy_device_combo.setMinimumWidth(420)
        self._adbspy_device_combo.currentIndexChanged.connect(self._adbspy_device_changed)
        device_row.addWidget(self._adbspy_device_combo, 2)
        self._adbspy_detail = make_label("", cls="muted")
        self._adbspy_detail.setWordWrap(True)
        device_row.addWidget(self._adbspy_detail, 1)
        card_lay.addLayout(device_row)
        lay.addWidget(card)

        self._adbspy_tabs = QTabWidget()
        lay.addWidget(self._adbspy_tabs, 1)

        # -- one-shot command terminal ---------------------------------
        cmd_page = QWidget()
        cmd_lay = QVBoxLayout(cmd_page)
        cmd_lay.setContentsMargins(10, 10, 10, 10)
        cmd_lay.setSpacing(8)
        cmd_bar = QHBoxLayout()
        cmd_bar.setSpacing(8)
        self._adbspy_cmd_run_btn = make_button(
            "▶ 运行", self._adbspy_run_command, cls="primary"
        )
        self._adbspy_cmd_stop_btn = make_button(
            "■ 停止", self._adbspy_stop_command, cls="danger"
        )
        self._adbspy_cmd_stop_btn.setEnabled(False)
        cmd_bar.addWidget(self._adbspy_cmd_run_btn)
        cmd_bar.addWidget(self._adbspy_cmd_stop_btn)
        cmd_bar.addStretch()
        cmd_bar.addWidget(make_button("清空", lambda: self._adbspy_cmd_output.clear()))
        cmd_lay.addLayout(cmd_bar)
        cmd_input_row = QHBoxLayout()
        cmd_input_row.setSpacing(8)
        cmd_input_row.addWidget(make_label("$", cls="muted", mono=True))
        self._adbspy_cmd_input = make_entry("输入 shell 命令，例如 ls -la /sdcard")
        self._adbspy_cmd_input.returnPressed.connect(self._adbspy_run_command)
        cmd_input_row.addWidget(self._adbspy_cmd_input, 1)
        cmd_lay.addLayout(cmd_input_row)
        self._adbspy_cmd_output = QPlainTextEdit()
        self._adbspy_cmd_output.setReadOnly(True)
        self._adbspy_cmd_output.setFont(mono_font())
        self._adbspy_cmd_output.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._adbspy_cmd_output.setMaximumBlockCount(5000)
        self._adbspy_cmd_output.setPlaceholderText("命令输出会显示在这里")
        cmd_lay.addWidget(self._adbspy_cmd_output, 1)
        self._adbspy_cmd_tab = self._adbspy_tabs.addTab(cmd_page, "命令终端")

        # -- interactive terminal --------------------------------------
        term_page = QWidget()
        term_lay = QVBoxLayout(term_page)
        term_lay.setContentsMargins(10, 10, 10, 10)
        term_lay.setSpacing(8)
        term_bar = QHBoxLayout()
        term_bar.setSpacing(8)
        self._adbspy_term_status = make_label("未连接", cls="muted")
        term_bar.addWidget(self._adbspy_term_status)
        term_bar.addStretch()
        self._adbspy_term_interrupt_btn = make_button(
            "中断 ^C", self._adbspy_term_interrupt
        )
        self._adbspy_term_paste_btn = make_button(
            "粘贴", lambda: self._adbspy_term_view.paste_clipboard()
        )
        self._adbspy_term_copy_btn = make_button(
            "复制", lambda: self._adbspy_term_view.copy_selection()
        )
        term_bar.addWidget(self._adbspy_term_interrupt_btn)
        term_bar.addWidget(self._adbspy_term_paste_btn)
        term_bar.addWidget(self._adbspy_term_copy_btn)
        term_bar.addWidget(make_button("清空", self._adbspy_term_clear))
        term_bar.addWidget(make_button("重新连接", self._adbspy_term_reconnect))
        term_lay.addLayout(term_bar)
        self._adbspy_term_view = TerminalView(self._theme_name)
        self._adbspy_term_view.data_out.connect(self._adbspy_term_write)
        self._adbspy_term_view.size_changed.connect(self._adbspy_term_resized)
        term_lay.addWidget(self._adbspy_term_view, 1)
        term_hint = make_label(
            "直接输入命令 · Ctrl+Shift+C/V 复制粘贴 · Ctrl+C 中断"
            " · Shift+PageUp/PageDown 回滚",
            cls="muted",
        )
        term_hint.setWordWrap(True)
        term_lay.addWidget(term_hint)
        self._adbspy_term_tab = self._adbspy_tabs.addTab(
            term_page, "交互式终端"
        )

        # -- file manager ----------------------------------------------
        file_page = QWidget()
        file_lay = QVBoxLayout(file_page)
        file_lay.setContentsMargins(10, 10, 10, 10)
        file_lay.setSpacing(8)
        path_row = QHBoxLayout()
        path_row.setSpacing(8)
        path_row.addWidget(make_label("路径", cls="muted"))
        self._adbspy_path_ent = make_entry("/sdcard")
        self._adbspy_path_ent.setText(self._adbspy_path)
        self._adbspy_path_ent.returnPressed.connect(self._adbspy_navigate)
        path_row.addWidget(self._adbspy_path_ent, 1)
        path_row.addWidget(make_button("上级", self._adbspy_go_up))
        path_row.addWidget(make_button("刷新", self._adbspy_refresh_files))
        file_lay.addLayout(path_row)

        action_row = QHBoxLayout()
        action_row.setSpacing(8)
        self._adbspy_upload_btn = make_button("上传", self._adbspy_upload)
        self._adbspy_download_btn = make_button("下载", self._adbspy_download)
        self._adbspy_edit_btn = make_button("查看/编辑", self._adbspy_edit_selected)
        self._adbspy_mkdir_btn = make_button("新建文件夹", self._adbspy_mkdir)
        self._adbspy_rename_btn = make_button("重命名", self._adbspy_rename)
        self._adbspy_delete_btn = make_button("删除", self._adbspy_delete, cls="danger")
        for button in (
            self._adbspy_upload_btn,
            self._adbspy_download_btn,
            self._adbspy_edit_btn,
            self._adbspy_mkdir_btn,
            self._adbspy_rename_btn,
            self._adbspy_delete_btn,
        ):
            action_row.addWidget(button)
        action_row.addStretch()
        self._adbspy_file_status = make_label("", cls="muted")
        action_row.addWidget(self._adbspy_file_status)
        file_lay.addLayout(action_row)

        self._adbspy_file_table = QTableWidget(0, 4)
        self._adbspy_file_table.setHorizontalHeaderLabels(
            ["名称", "大小", "权限", "修改时间"]
        )
        self._adbspy_file_table.verticalHeader().setVisible(False)
        self._adbspy_file_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self._adbspy_file_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self._adbspy_file_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self._adbspy_file_table.setAlternatingRowColors(True)
        self._adbspy_file_table.setShowGrid(False)
        header = self._adbspy_file_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column in (1, 2, 3):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        self._adbspy_file_table.itemSelectionChanged.connect(self._adbspy_update)
        self._adbspy_file_table.cellDoubleClicked.connect(self._adbspy_file_open)
        file_lay.addWidget(self._adbspy_file_table, 1)
        self._adbspy_file_tab = self._adbspy_tabs.addTab(file_page, "文件管理")

        self._adbspy_tabs.currentChanged.connect(self._adbspy_tab_changed)

        safety = make_label(
            "所有操作只使用本机 adb 与已授权设备；文件删除直接执行 rm -rf，"
            "受保护路径 /、/system、/data 会被拒绝。",
            cls="muted",
        )
        safety.setWordWrap(True)
        lay.addWidget(safety)

        self._stack.addWidget(page)
        self._page_map["adbspy"] = self._stack.count() - 1
        self._adbspy_sync_devices()
        self._adbspy_update()

    def _adbspy_adb_path(self) -> str:
        return self._adb_path_ent.text().strip() or find_adb()

    def _adbspy_serial(self) -> str:
        value = self._adbspy_device_combo.currentData()
        return str(value or "")

    @staticmethod
    def _adbspy_proc_running(proc) -> bool:
        if proc is None:
            return False
        if isinstance(proc, AdbShellSession):
            return proc.running
        return proc.state() != QProcess.ProcessState.NotRunning

    @staticmethod
    def _adbspy_read_proc(proc) -> str:
        return bytes(proc.readAllStandardOutput()).decode("utf-8", errors="replace")

    @staticmethod
    def _adbspy_append(view: QPlainTextEdit, text: str) -> None:
        if not text:
            return
        view.moveCursor(QTextCursor.MoveOperation.End)
        view.insertPlainText(text)
        view.ensureCursorVisible()

    @staticmethod
    def _adbspy_size_text(value: str) -> str:
        try:
            size = int(str(value))
        except (TypeError, ValueError):
            return str(value or "")
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if size < 1024 or unit == "TB":
                return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
            size /= 1024
        return ""

    def _adbspy_sync_devices(self) -> None:
        if not hasattr(self, "_adbspy_device_combo"):
            return
        previous = self._adbspy_serial()
        options = []
        for index in range(self._device_combo.count()):
            data = self._device_combo.itemData(index)
            if not isinstance(data, dict):
                continue
            if data.get("state") != "device" or not data.get("serial"):
                continue
            options.append((data.get("label") or data["serial"], data["serial"]))
        if not options:
            for device in self._devices:
                if getattr(device, "online", False):
                    options.append((device.label, device.serial))
        combo = self._adbspy_device_combo
        combo.blockSignals(True)
        combo.clear()
        if options:
            for label, serial in options:
                combo.addItem(label, serial)
            target = previous or self._serial
            selected = 0
            for index in range(combo.count()):
                if combo.itemData(index) == target:
                    selected = index
                    break
            combo.setCurrentIndex(selected)
            combo.setEnabled(True)
        else:
            combo.addItem("未检测到已授权设备", "")
            combo.setEnabled(False)
        combo.blockSignals(False)
        if previous != self._adbspy_serial():
            self._adbspy_device_changed()
        else:
            self._adbspy_update()

    def _adbspy_refresh(self) -> None:
        self._adbspy_file_status.setText("正在刷新设备…")
        self._refresh_devices(persist=False)

    def _adbspy_update(self, message: str = "") -> None:
        serial = self._adbspy_serial()
        c = THEMES[self._theme_name]
        if serial:
            self._adbspy_badge.setText("● 已连接")
            self._adbspy_badge.setStyleSheet(f"color:{c['success']};")
            self._adbspy_detail.setText(f"{serial} · adb: {self._adbspy_adb_path()}")
        else:
            self._adbspy_badge.setText("○ 未选择设备")
            self._adbspy_badge.setStyleSheet(f"color:{c['text3']};")
            self._adbspy_detail.setText("请先在「控制台」连接设备，或点击刷新设备。")
        cmd_running = self._adbspy_proc_running(self._adbspy_cmd_proc)
        file_busy = self._adbspy_proc_running(self._adbspy_file_proc)
        edit_busy = self._adbspy_proc_running(self._adbspy_edit_proc)
        selected = self._adbspy_selected_entry()
        self._adbspy_cmd_run_btn.setEnabled(bool(serial) and not cmd_running)
        self._adbspy_cmd_stop_btn.setEnabled(cmd_running)
        term_running = self._adbspy_proc_running(self._adbspy_term_proc)
        self._adbspy_term_interrupt_btn.setEnabled(bool(serial) and term_running)
        self._adbspy_term_paste_btn.setEnabled(bool(serial))
        self._adbspy_term_copy_btn.setEnabled(True)
        for button in (
            self._adbspy_upload_btn,
            self._adbspy_mkdir_btn,
        ):
            button.setEnabled(bool(serial) and not file_busy)
        for button in (
            self._adbspy_download_btn,
            self._adbspy_rename_btn,
            self._adbspy_delete_btn,
        ):
            button.setEnabled(bool(serial) and not file_busy and selected is not None)
        self._adbspy_edit_btn.setEnabled(
            bool(serial)
            and not file_busy
            and not edit_busy
            and selected is not None
            and not selected.get("is_dir")
        )
        self._adbspy_path_ent.setEnabled(bool(serial) and not file_busy)
        if message:
            self._adbspy_file_status.setText(message)

    def _adbspy_device_changed(self, index: int = -1) -> None:
        serial = self._adbspy_serial()
        if serial == self._adbspy_active_serial:
            self._adbspy_update()
            return
        self._adbspy_active_serial = serial
        self._adbspy_stop_command(silent=True)
        self._adbspy_term_stop(silent=True)
        self._adbspy_file_cancel()
        self._adbspy_edit_cancel()
        self._adbspy_cmd_output.clear()
        self._adbspy_term_view.reset_session()
        self._adbspy_file_table.setRowCount(0)
        self._adbspy_path = "/sdcard"
        self._adbspy_path_ent.setText(self._adbspy_path)
        self._adbspy_term_status.setText("未连接")
        self._adbspy_file_status.setText("")
        self._adbspy_update()
        if not serial:
            return
        if self._adbspy_tabs.currentIndex() == self._adbspy_term_tab:
            self._adbspy_term_ensure()
        elif self._adbspy_tabs.currentIndex() == self._adbspy_file_tab:
            self._adbspy_navigate("/sdcard")

    def _adbspy_tab_changed(self, index: int) -> None:
        if index == self._adbspy_term_tab:
            self._adbspy_term_ensure()
            self._adbspy_term_view.setFocus()
        elif index == self._adbspy_file_tab and self._adbspy_serial():
            self._adbspy_navigate(self._adbspy_path)

    # -- command terminal ------------------------------------------------

    def _adbspy_run_command(self) -> None:
        serial = self._adbspy_serial()
        command = self._adbspy_cmd_input.text().strip()
        if not serial:
            self._adbspy_cmd_output.appendPlainText("[未选择设备]")
            return
        if not command:
            return
        if self._adbspy_proc_running(self._adbspy_cmd_proc):
            self._adbspy_cmd_output.appendPlainText("[上一条命令仍在运行]")
            return
        self._adbspy_append(self._adbspy_cmd_output, f"$ {command}\n")
        proc = QProcess(self)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        proc.readyReadStandardOutput.connect(
            lambda: self._adbspy_append(self._adbspy_cmd_output, self._adbspy_read_proc(proc))
        )
        proc.finished.connect(
            lambda code, status: self._adbspy_command_done(proc, code, status)
        )
        proc.errorOccurred.connect(
            lambda error: self._adbspy_process_error(proc, error, "命令终端")
        )
        self._adbspy_cmd_proc = proc
        proc.start(self._adbspy_adb_path(), ["-s", serial, "shell", command])
        self._adbspy_cmd_input.clear()
        self._adbspy_update()

    def _adbspy_command_done(self, proc, code: int, status) -> None:
        if proc is not self._adbspy_cmd_proc:
            return
        self._adbspy_cmd_proc = None
        suffix = "崩溃" if status == QProcess.ExitStatus.CrashExit else "退出码"
        self._adbspy_append(self._adbspy_cmd_output, f"[{suffix} {code}]\n")
        self._adbspy_update()

    def _adbspy_stop_command(self, silent: bool = False) -> None:
        proc = self._adbspy_cmd_proc
        if proc is None:
            return
        self._adbspy_cmd_proc = None
        if self._adbspy_proc_running(proc):
            proc.kill()
            proc.waitForFinished(1000)
        if not silent:
            self._adbspy_append(self._adbspy_cmd_output, "[已停止]\n")
        self._adbspy_update()

    def _adbspy_process_error(self, proc, error, label: str) -> None:
        if error != QProcess.ProcessError.FailedToStart:
            return
        if proc is self._adbspy_cmd_proc:
            self._adbspy_cmd_proc = None
            self._adbspy_cmd_output.appendPlainText(
                f"[{label}启动失败: {proc.errorString()}]"
            )
        elif proc is self._adbspy_file_proc:
            self._adbspy_file_proc = None
            self._adbspy_file_status.setText(
                f"{label}启动失败: {proc.errorString()}"
            )
        proc.deleteLater()
        self._adbspy_update()

    # -- interactive terminal --------------------------------------------

    def _adbspy_term_shell_command(self) -> str:
        rows, cols = self._adbspy_term_view.terminal_size()
        rows = max(10, min(int(rows), 80))
        cols = max(30, min(int(cols), 240))
        return (
            "export TERM=xterm-256color; "
            f"stty rows {rows} cols {cols} 2>/dev/null; "
            "exec /system/bin/sh -i"
        )

    def _adbspy_term_ensure(self) -> None:
        serial = self._adbspy_serial()
        if not serial:
            self._adbspy_term_status.setText("未选择设备")
            return
        session = self._adbspy_term_proc
        if self._adbspy_proc_running(session) and self._adbspy_term_serial == serial:
            self._adbspy_term_status.setText(f"已连接 · {serial}")
            return
        self._adbspy_term_stop(silent=True)
        self._adbspy_term_pending = b""
        self._adbspy_term_view.reset_session()
        session = AdbShellSession(self)
        session.output.connect(self._adbspy_term_view.feed)
        session.started.connect(lambda: self._adbspy_term_started(session))
        session.finished.connect(lambda: self._adbspy_term_done(session))
        session.failed.connect(lambda message: self._adbspy_term_failed(session, message))
        self._adbspy_term_proc = session
        self._adbspy_term_serial = serial
        self._adbspy_term_status.setText("正在连接…")
        rows, cols = self._adbspy_term_view.terminal_size()
        session.start(serial, self._adbspy_term_shell_command(), rows, cols)
        self._adbspy_update()

    def _adbspy_term_started(self, session) -> None:
        if session is not self._adbspy_term_proc:
            return
        self._adbspy_term_status.setText(f"已连接 · {self._adbspy_term_serial}")
        pending, self._adbspy_term_pending = self._adbspy_term_pending, b""
        if pending:
            session.write(pending)
        if self._adbspy_tabs.currentIndex() == self._adbspy_term_tab:
            self._adbspy_term_view.setFocus()
        self._adbspy_update()

    def _adbspy_term_done(self, session) -> None:
        if session is not self._adbspy_term_proc:
            return
        self._adbspy_term_proc = None
        self._adbspy_term_serial = ""
        self._adbspy_term_pending = b""
        self._adbspy_term_status.setText("已断开")
        self._adbspy_term_view.feed_text(tr("\r\n[连接结束]\r\n"))
        session.deleteLater()
        self._adbspy_update()

    def _adbspy_term_failed(self, session, message: str) -> None:
        if session is not self._adbspy_term_proc:
            return
        self._adbspy_term_proc = None
        self._adbspy_term_serial = ""
        self._adbspy_term_pending = b""
        self._adbspy_term_status.setText("连接失败")
        self._adbspy_term_view.feed_text(
            tr("\r\n[交互式终端启动失败: ") + message + "]\r\n"
        )
        session.deleteLater()
        self._adbspy_update()

    def _adbspy_term_stop(self, silent: bool = False) -> None:
        session = self._adbspy_term_proc
        self._adbspy_term_pending = b""
        if session is None:
            self._adbspy_term_serial = ""
            return
        self._adbspy_term_proc = None
        self._adbspy_term_serial = ""
        session.stop()
        session.deleteLater()
        if not silent:
            self._adbspy_term_view.feed_text(tr("\r\n[连接已断开]\r\n"))
            self._adbspy_term_status.setText("已断开")
        self._adbspy_update()

    def _adbspy_term_reconnect(self) -> None:
        self._adbspy_term_stop(silent=True)
        self._adbspy_term_ensure()

    def _adbspy_term_clear(self) -> None:
        self._adbspy_term_view.clear_view()
        self._adbspy_term_view.setFocus()

    def _adbspy_term_write(self, data: bytes) -> None:
        if not data:
            return
        session = self._adbspy_term_proc
        if session is None or not session.active:
            if not self._adbspy_serial():
                self._adbspy_term_status.setText("未选择设备")
                return
            self._adbspy_term_ensure()
            session = self._adbspy_term_proc
        if session is None:
            return
        if not session.running:
            self._adbspy_term_pending += bytes(data)
            return
        session.write(bytes(data))

    def _adbspy_term_interrupt(self) -> None:
        session = self._adbspy_term_proc
        if self._adbspy_proc_running(session):
            session.write(b"\x03")
            self._adbspy_term_view.setFocus()

    def _adbspy_term_resized(self, rows: int, cols: int) -> None:
        session = self._adbspy_term_proc
        if session is not None and session.running:
            session.resize(rows, cols)

    # -- file manager ----------------------------------------------------

    def _adbspy_safe_path(self, value: str, protect: bool = False) -> str:
        try:
            return remote_path(value, protect=protect)
        except AdbSpyError as exc:
            self._adbspy_file_status.setText(str(exc))
            return ""

    def _adbspy_selected_entry(self):
        table = getattr(self, "_adbspy_file_table", None)
        if table is None:
            return None
        row = table.currentRow()
        if row < 0:
            return None
        item = table.item(row, 0)
        if item is None:
            return None
        entry = item.data(Qt.ItemDataRole.UserRole)
        return entry if isinstance(entry, dict) else None

    def _adbspy_join(self, name: str) -> str:
        return posixpath.normpath(posixpath.join(self._adbspy_path, name))

    def _adbspy_navigate(self, path: str = "") -> None:
        if self._adbspy_proc_running(self._adbspy_file_proc) or self._adbspy_proc_running(
            self._adbspy_edit_proc
        ):
            self._adbspy_file_status.setText("文件操作进行中，请稍候")
            return
        target = self._adbspy_safe_path(path or self._adbspy_path_ent.text())
        if not target:
            return
        serial = self._adbspy_serial()
        if not serial:
            self._adbspy_file_status.setText("未选择设备")
            return
        self._adbspy_path = target
        self._adbspy_path_ent.setText(target)
        command = f"ls -la {shlex.quote(target.rstrip('/') + '/')}"
        self._adbspy_run_file(
            ["-s", serial, "shell", command],
            "读取目录",
            lambda text: self._adbspy_files_loaded(text),
        )

    def _adbspy_refresh_files(self) -> None:
        self._adbspy_navigate(self._adbspy_path)

    def _adbspy_go_up(self) -> None:
        parent = posixpath.dirname(self._adbspy_path) or "/"
        if parent == self._adbspy_path:
            return
        self._adbspy_navigate(parent)

    def _adbspy_files_loaded(self, text: str) -> None:
        entries = [
            entry
            for entry in parse_ls(text)
            if entry.get("name") not in (".", "..")
        ]
        entries.sort(
            key=lambda entry: (
                not bool(entry.get("is_dir")),
                str(entry.get("name", "")).lower(),
            )
        )
        table = self._adbspy_file_table
        table.setUpdatesEnabled(False)
        table.setRowCount(0)
        for entry in entries:
            row = table.rowCount()
            table.insertRow(row)
            name = str(entry.get("name", ""))
            display = name + "/" if entry.get("is_dir") and not name.endswith("/") else name
            name_item = QTableWidgetItem(display)
            name_item.setData(Qt.ItemDataRole.UserRole, entry)
            name_item.setToolTip(name)
            table.setItem(row, 0, name_item)
            table.setItem(
                row, 1, QTableWidgetItem(self._adbspy_size_text(entry.get("size", "")))
            )
            table.setItem(row, 2, QTableWidgetItem(str(entry.get("permissions", ""))))
            table.setItem(
                row,
                3,
                QTableWidgetItem(
                    f"{entry.get('date', '')} {entry.get('time', '')}".strip()
                ),
            )
        table.setUpdatesEnabled(True)
        table.clearSelection()
        self._adbspy_file_status.setText(
            f"{len(entries)} 项 · {self._adbspy_path}"
            if entries
            else f"空目录 · {self._adbspy_path}"
        )
        self._adbspy_update()

    def _adbspy_file_open(self, row: int, column: int) -> None:
        item = self._adbspy_file_table.item(row, 0)
        if item is None:
            return
        entry = item.data(Qt.ItemDataRole.UserRole)
        if not isinstance(entry, dict):
            return
        if entry.get("is_dir"):
            self._adbspy_navigate(self._adbspy_join(str(entry.get("name", ""))))
        else:
            self._adbspy_open_editor(entry)

    def _adbspy_edit_selected(self) -> None:
        entry = self._adbspy_selected_entry()
        if entry is None:
            return
        if entry.get("is_dir"):
            self._adbspy_file_status.setText("请选择文件")
            return
        self._adbspy_open_editor(entry)

    def _adbspy_open_editor(self, entry: dict) -> None:
        serial = self._adbspy_serial()
        if not serial:
            self._adbspy_file_status.setText("未选择设备")
            return
        dialog = self._adbspy_edit_dialog
        if dialog is not None:
            dialog.raise_()
            dialog.activateWindow()
            self._adbspy_file_status.setText("请先关闭当前编辑器")
            return
        if self._adbspy_proc_running(self._adbspy_file_proc) or self._adbspy_proc_running(
            self._adbspy_edit_proc
        ):
            self._adbspy_file_status.setText("文件操作进行中，请稍候")
            return
        name = str(entry.get("name", ""))
        remote = self._adbspy_safe_path(self._adbspy_join(name))
        if not remote:
            return
        try:
            size = int(str(entry.get("size", "")))
        except (TypeError, ValueError):
            size = None
        if size is not None and size > ADBSPY_EDIT_MAX:
            QMessageBox.warning(
                self,
                "文件过大",
                f"文件大小 {self._adbspy_size_text(str(size))}，"
                "超过 2 MiB，无法在编辑器中打开。",
            )
            return
        proc = QProcess(self)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        chunks = bytearray()

        def collect() -> None:
            chunks.extend(bytes(proc.readAllStandardOutput()))

        def finished(code: int, status) -> None:
            collect()
            self._adbspy_editor_loaded(
                proc, code, status, serial, remote, bytes(chunks)
            )

        proc.readyReadStandardOutput.connect(collect)
        proc.finished.connect(finished)
        proc.errorOccurred.connect(
            lambda error: self._adbspy_editor_error(proc, error, "读取")
        )
        self._adbspy_edit_proc = proc
        self._adbspy_file_status.setText(f"读取 {name}…")
        proc.start(
            self._adbspy_adb_path(),
            ["-s", serial, "exec-out", "cat", remote],
        )
        self._adbspy_update()

    def _adbspy_editor_loaded(
        self, proc, code: int, status, serial: str, remote: str, data: bytes
    ) -> None:
        if proc is not self._adbspy_edit_proc:
            return
        self._adbspy_edit_proc = None
        stderr = bytes(proc.readAllStandardError()).decode("utf-8", errors="replace")
        error_string = proc.errorString()
        proc.deleteLater()
        if code != 0 or status == QProcess.ExitStatus.CrashExit:
            detail = stderr.strip().splitlines()
            message = detail[-1] if detail else error_string
            self._adbspy_file_status.setText(f"读取文件失败: {message}")
            QMessageBox.warning(self, "无法打开文件", f"读取文件失败: {message}")
            self._adbspy_update()
            return
        if len(data) > ADBSPY_EDIT_MAX:
            QMessageBox.warning(
                self,
                "文件过大",
                "文件超过 2 MiB，无法在编辑器中打开。",
            )
            self._adbspy_update()
            return
        if b"\x00" in data:
            QMessageBox.warning(
                self,
                "无法打开文件",
                "文件包含 NUL 字节，可能是二进制文件，无法以文本编辑。",
            )
            self._adbspy_update()
            return
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            QMessageBox.warning(
                self,
                "无法打开文件",
                "文件不是有效的 UTF-8 文本，无法以文本编辑。",
            )
            self._adbspy_update()
            return
        dialog = AdbFileEditorDialog(
            remote,
            text,
            lambda edited: self._adbspy_save_editor(remote, serial, edited),
            self,
        )
        dialog.finished.connect(lambda _: self._adbspy_editor_closed(dialog))
        self._adbspy_edit_dialog = dialog
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()
        self._adbspy_file_status.setText(f"已打开 {os.path.basename(remote)}")
        self._adbspy_update()

    def _adbspy_editor_closed(self, dialog) -> None:
        if dialog is self._adbspy_edit_dialog:
            self._adbspy_edit_dialog = None
        dialog.deleteLater()
        self._adbspy_update()

    def _adbspy_editor_error(self, proc, error, action: str) -> None:
        if error != QProcess.ProcessError.FailedToStart:
            return
        if proc is not self._adbspy_edit_proc:
            return
        self._adbspy_edit_proc = None
        self._adbspy_cleanup_edit_temp()
        message = f"{action}启动失败: {proc.errorString()}"
        dialog = self._adbspy_edit_dialog
        if dialog is not None:
            dialog.save_failed(message)
        else:
            self._adbspy_file_status.setText(message)
            QMessageBox.warning(self, "无法打开文件", message)
        proc.deleteLater()
        self._adbspy_update()

    def _adbspy_cleanup_edit_temp(self) -> None:
        temp, self._adbspy_edit_temp = self._adbspy_edit_temp, ""
        if temp:
            try:
                os.unlink(temp)
            except OSError:
                pass

    def _adbspy_save_editor(self, remote: str, serial: str, text: str) -> None:
        dialog = self._adbspy_edit_dialog
        if dialog is None:
            return
        if not serial:
            dialog.save_failed("设备已断开")
            return
        if self._adbspy_proc_running(self._adbspy_edit_proc):
            dialog.save_failed("另一个文件操作仍在进行，请稍候")
            return
        data = text.encode("utf-8")
        if len(data) > ADBSPY_EDIT_MAX:
            dialog.save_failed("文件超过 2 MiB，无法保存")
            return
        try:
            fd, temp = tempfile.mkstemp(prefix="badger-edit-", suffix=".txt")
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        except OSError as exc:
            dialog.save_failed(f"创建临时文件失败: {exc}")
            return
        self._adbspy_edit_temp = temp
        proc = QProcess(self)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        chunks: list[str] = []
        proc.readyReadStandardOutput.connect(
            lambda: chunks.append(self._adbspy_read_proc(proc))
        )
        proc.finished.connect(
            lambda code, status: self._adbspy_editor_saved(
                proc, code, status, remote, text, "".join(chunks)
            )
        )
        proc.errorOccurred.connect(
            lambda error: self._adbspy_editor_error(proc, error, "保存")
        )
        self._adbspy_edit_proc = proc
        self._adbspy_file_status.setText(f"保存 {os.path.basename(remote)}…")
        proc.start(
            self._adbspy_adb_path(),
            ["-s", serial, "push", temp, remote],
        )
        self._adbspy_update()

    def _adbspy_editor_saved(
        self, proc, code: int, status, remote: str, text: str, output: str
    ) -> None:
        if proc is not self._adbspy_edit_proc:
            return
        self._adbspy_edit_proc = None
        self._adbspy_cleanup_edit_temp()
        error_string = proc.errorString()
        proc.deleteLater()
        dialog = self._adbspy_edit_dialog
        if code != 0 or status == QProcess.ExitStatus.CrashExit:
            detail = output.strip().splitlines()
            message = detail[-1] if detail else error_string
            if dialog is not None:
                dialog.save_failed(message)
            else:
                self._adbspy_file_status.setText(f"保存文件失败: {message}")
                QMessageBox.warning(self, "保存失败", f"保存文件失败: {message}")
            self._log_add("error", f"保存文件失败: {remote}: {message}", "ADBSpy")
            self._adbspy_update()
            return
        if dialog is not None:
            dialog.save_ok(text)
        self._adbspy_file_status.setText("已保存到设备")
        self._log_add("info", f"已保存到设备: {remote}", "ADBSpy")
        self._adbspy_refresh_files()
        self._adbspy_update()

    def _adbspy_edit_cancel(self) -> None:
        proc = self._adbspy_edit_proc
        self._adbspy_edit_proc = None
        dialog = self._adbspy_edit_dialog
        if dialog is not None:
            dialog.cancel_save()
        if self._adbspy_proc_running(proc):
            proc.kill()
            proc.waitForFinished(1000)
        if proc is not None:
            proc.deleteLater()
        self._adbspy_cleanup_edit_temp()

    def _adbspy_run_file(self, args: list, action: str, on_done) -> None:
        if self._adbspy_proc_running(self._adbspy_file_proc) or self._adbspy_proc_running(
            self._adbspy_edit_proc
        ):
            self._adbspy_file_status.setText("文件操作进行中，请稍候")
            return
        proc = QProcess(self)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        chunks: list[str] = []
        proc.readyReadStandardOutput.connect(
            lambda: chunks.append(self._adbspy_read_proc(proc))
        )
        proc.finished.connect(
            lambda code, status: self._adbspy_file_done(
                proc, code, status, action, "".join(chunks), on_done
            )
        )
        proc.errorOccurred.connect(
            lambda error: self._adbspy_process_error(proc, error, action)
        )
        self._adbspy_file_proc = proc

        self._adbspy_file_status.setText(f"{action}…")
        proc.start(self._adbspy_adb_path(), args)
        self._adbspy_update()

    def _adbspy_file_done(
        self, proc, code: int, status, action: str, text: str, on_done
    ) -> None:
        if proc is not self._adbspy_file_proc:
            return
        self._adbspy_file_proc = None
        if code != 0 or status == QProcess.ExitStatus.CrashExit:
            detail = text.strip().splitlines()
            message = detail[-1] if detail else proc.errorString()
            self._adbspy_file_status.setText(f"{action}失败: {message}")
            self._log_add("error", f"{action}失败: {message}", "ADBSpy")
        else:
            on_done(text)
        self._adbspy_update()

    def _adbspy_file_success(self, action: str, refresh: bool = True) -> None:
        self._adbspy_file_status.setText(f"{action}完成")
        self._log_add("info", f"{action}完成: {self._adbspy_path}", "ADBSpy")
        if refresh:
            self._adbspy_navigate(self._adbspy_path)

    def _adbspy_file_cancel(self) -> None:
        proc = self._adbspy_file_proc
        self._adbspy_file_proc = None
        if self._adbspy_proc_running(proc):
            proc.kill()
            proc.waitForFinished(1000)

    def _adbspy_upload(self) -> None:
        serial = self._adbspy_serial()
        if not serial or self._adbspy_proc_running(self._adbspy_file_proc):
            return
        local, _ = QFileDialog.getOpenFileName(self, "上传到设备", "", "所有文件 (*)")
        if not local:
            return
        target = posixpath.join(self._adbspy_path, os.path.basename(local))
        self._adbspy_run_file(
            ["-s", serial, "push", local, target],
            "上传",
            lambda text: self._adbspy_file_success("上传"),
        )

    def _adbspy_download(self) -> None:
        serial = self._adbspy_serial()
        entry = self._adbspy_selected_entry()
        if not serial or entry is None or entry.get("is_dir"):
            return
        name = str(entry.get("name", ""))
        local, _ = QFileDialog.getSaveFileName(self, "保存文件", name)
        if not local:
            return
        remote = self._adbspy_join(name)
        self._adbspy_run_file(
            ["-s", serial, "pull", remote, local],
            "下载",
            lambda text: self._adbspy_file_success("下载", refresh=False),
        )

    def _adbspy_mkdir(self) -> None:
        serial = self._adbspy_serial()
        if not serial or self._adbspy_proc_running(self._adbspy_file_proc):
            return
        name, ok = QInputDialog.getText(self, "新建文件夹", "名称")
        name = name.strip()
        if not ok or not name:
            return
        if "/" in name or name in (".", ".."):
            self._adbspy_file_status.setText("名称不能包含 / 或为 . / ..")
            return
        target = self._adbspy_safe_path(self._adbspy_join(name))
        if not target:
            return
        self._adbspy_run_file(
            ["-s", serial, "shell", f"mkdir -p {shlex.quote(target)}"],
            "新建文件夹",
            lambda text: self._adbspy_file_success("新建文件夹"),
        )

    def _adbspy_rename(self) -> None:
        serial = self._adbspy_serial()
        entry = self._adbspy_selected_entry()
        if not serial or entry is None or self._adbspy_proc_running(self._adbspy_file_proc):
            return
        name = str(entry.get("name", ""))
        new_name, ok = QInputDialog.getText(self, "重命名", "新名称", text=name)
        new_name = new_name.strip()
        if not ok or not new_name or new_name == name:
            return
        if "/" in new_name or new_name in (".", ".."):
            self._adbspy_file_status.setText("名称不能包含 / 或为 . / ..")
            return
        old_path = self._adbspy_join(name)
        new_path = self._adbspy_safe_path(self._adbspy_join(new_name))
        if not new_path:
            return
        self._adbspy_run_file(
            [
                "-s",
                serial,
                "shell",
                f"mv {shlex.quote(old_path)} {shlex.quote(new_path)}",
            ],
            "重命名",
            lambda text: self._adbspy_file_success("重命名"),
        )

    def _adbspy_delete(self) -> None:
        serial = self._adbspy_serial()
        entry = self._adbspy_selected_entry()
        if not serial or entry is None or self._adbspy_proc_running(self._adbspy_file_proc):
            return
        name = str(entry.get("name", ""))
        target = self._adbspy_safe_path(self._adbspy_join(name), protect=True)
        if not target:
            return
        answer = QMessageBox.question(
            self,
            "删除",
            f"确定删除 {target}？\n此操作直接执行 rm -rf，无法撤销。",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._adbspy_run_file(
            ["-s", serial, "shell", f"rm -rf {shlex.quote(target)}"],
            "删除",
            lambda text: self._adbspy_file_success("删除"),
        )

    def _adbspy_stop(self) -> None:
        self._adbspy_stop_command(silent=True)
        self._adbspy_term_stop(silent=True)
        self._adbspy_file_cancel()
        self._adbspy_edit_cancel()

    def _build_analysis(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        cfg = make_card()
        cfg_lay = QVBoxLayout(cfg)
        cfg_lay.setContentsMargins(16, 12, 16, 12)
        cfg_lay.setSpacing(8)

        row1 = QHBoxLayout()
        row1.setSpacing(8)
        row1.addWidget(make_label("包名", cls="muted"))
        self._analysis_package = QComboBox()
        self._analysis_package.setEditable(True)
        self._analysis_package.setMinimumWidth(300)
        self._analysis_package.setCurrentText(self._cfg.get("last_package", ""))
        self._analysis_package.currentTextChanged.connect(self._analysis_package_changed)
        row1.addWidget(self._analysis_package, 1)
        row1.addWidget(make_button("使用当前目标", self._analysis_use_target))
        cfg_lay.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(8)
        row2.addWidget(make_label("输出目录", cls="muted"))
        self._analysis_out = make_entry("分析输出目录")
        self._analysis_out.setText(self._cfg.get("output_dir", ANALYSIS_DIR))
        self._analysis_out.textChanged.connect(self._analysis_out_changed)
        row2.addWidget(self._analysis_out, 1)
        row2.addWidget(make_button("浏览", self._analysis_browse_out))
        row2.addWidget(make_button("打开", self._analysis_open_out))
        row2.addWidget(make_button("打开脱壳目录", self._open_dex_dump_dir))
        self._btn_save_source = make_button("保存源码", self._save_analysis_source)
        self._btn_save_source.setToolTip("把 jadx 反编译目录（.java、资源和清单）复制到你选择的位置")
        self._btn_save_source.setEnabled(False)
        row2.addWidget(self._btn_save_source)
        cfg_lay.addLayout(row2)

        row3 = QHBoxLayout()
        row3.setSpacing(8)
        row3.addWidget(make_label("jadx", cls="muted"))
        self._jadx_path = make_entry("jadx / jadx.bat 路径（留空自动检测）")
        self._jadx_path.setText(self._cfg.get("jadx_path", ""))
        self._jadx_path.textChanged.connect(self._jadx_changed)
        row3.addWidget(self._jadx_path, 1)
        row3.addWidget(make_button("检测", self._detect_jadx_clicked))
        row3.addWidget(make_button("下载到项目", self._download_jadx))
        row3.addWidget(make_button("浏览", self._analysis_browse_jadx))
        self._jadx_cb = QCheckBox("反编译源码")
        self._jadx_cb.setChecked(True)
        row3.addWidget(self._jadx_cb)
        cfg_lay.addLayout(row3)

        row4 = QHBoxLayout()
        row4.setSpacing(8)
        self._btn_analyze = make_button("◆ 拉取并分析", self._run_analysis, cls="primary")
        row4.addWidget(self._btn_analyze)
        row4.addWidget(make_button("仅拉取 APK", self._pull_apks_only))
        row4.addWidget(make_button("重新扫描已拉取 APK", self._rescan_apks))
        self._btn_dex_decompile = make_button("反编译脱壳 DEX", self._scan_dex_dumps)
        self._btn_dex_decompile.setToolTip(
            "反编译 dex_dump 并合并到 jadx/sources；取消「反编译源码」时只做敏感信息扫描"
        )
        row4.addWidget(self._btn_dex_decompile)
        self._btn_cancel_analysis = make_button("取消", self._cancel_analysis, cls="danger")
        self._btn_cancel_analysis.setEnabled(False)
        row4.addWidget(self._btn_cancel_analysis)
        row4.addWidget(make_button("导出 JSON", lambda: self._export_analysis("json")))
        row4.addWidget(make_button("导出 HTML", lambda: self._export_analysis("html")))
        row4.addStretch()
        self._analysis_summary = make_label("尚未分析", cls="muted")
        row4.addWidget(self._analysis_summary)
        cfg_lay.addLayout(row4)
        lay.addWidget(cfg)

        body = QSplitter(Qt.Orientation.Vertical)
        result_box = QWidget()
        result_lay = QVBoxLayout(result_box)
        result_lay.setContentsMargins(0, 0, 0, 0)
        result_lay.setSpacing(6)
        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)
        filter_row.addWidget(make_label("结果筛选", cls="muted"))
        self._finding_filter = make_entry("规则 / 文件 / 匹配内容")
        self._finding_filter.textChanged.connect(lambda _: self._render_findings())
        filter_row.addWidget(self._finding_filter, 1)
        result_lay.addLayout(filter_row)

        self._finding_tree = QTreeWidget()
        self._finding_tree.setHeaderLabels(["级别", "规则", "文件", "行", "匹配"])
        self._finding_tree.setRootIsDecorated(False)
        self._finding_tree.setAlternatingRowColors(True)
        self._finding_tree.setUniformRowHeights(True)
        header = self._finding_tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._finding_tree.itemSelectionChanged.connect(self._finding_selection_changed)
        result_lay.addWidget(self._finding_tree, 1)
        body.addWidget(result_box)

        self._analysis_detail = QPlainTextEdit()
        self._analysis_detail.setReadOnly(True)
        self._analysis_detail.setFont(mono_font())
        self._analysis_detail.setPlaceholderText("选择一条结果查看上下文")
        body.addWidget(self._analysis_detail)

        log_box = QWidget()
        log_lay = QVBoxLayout(log_box)
        log_lay.setContentsMargins(0, 0, 0, 0)
        log_lay.setSpacing(4)
        log_head = QHBoxLayout()
        log_head.addWidget(make_label("分析日志", cls="muted"))
        log_head.addStretch()
        log_lay.addLayout(log_head)
        self._analysis_log = LogView(self._theme_name)
        log_lay.addWidget(self._analysis_log, 1)
        body.addWidget(log_box)
        body.setSizes([300, 180, 120])
        lay.addWidget(body, 1)

        self._stack.addWidget(page)
        self._page_map["analysis"] = self._stack.count() - 1

    # ──────────────────────────────────────────────────────────────
    # AI 自动化 / MCP
    # ──────────────────────────────────────────────────────────────

    def _mcp_python(self) -> str:
        candidates = [
            os.path.join(BASE_DIR, ".venv", "Scripts", "python.exe"),
            os.path.join(BASE_DIR, ".venv", "bin", "python"),
        ]
        for candidate in candidates:
            if os.path.isfile(candidate):
                return candidate
        return sys.executable

    def _mcp_launch(self) -> List[str]:
        if getattr(sys, "frozen", False):
            return [sys.executable, "--mcp"]
        return [self._mcp_python(), os.path.join(BASE_DIR, "mcp_server.py")]

    def _mcp_command(self) -> str:
        return subprocess.list2cmdline(self._mcp_launch())

    def _mcp_client_config(self) -> str:
        command = self._mcp_launch()
        config = {
            "mcpServers": {
                "badger": {
                    "command": command[0],
                    "args": command[1:],
                    "env": {"PYTHONIOENCODING": "utf-8"},
                }
            }
        }
        return json.dumps(config, ensure_ascii=False, indent=2)

    def _build_auto(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        mcp = make_card()
        mcp_lay = QVBoxLayout(mcp)
        mcp_lay.setContentsMargins(16, 12, 16, 12)
        mcp_lay.setSpacing(8)
        title = QHBoxLayout()
        title.setSpacing(8)
        title.addWidget(make_label("MCP 工具服务", cls="cardTitle"))
        title.addStretch()
        self._auto_mcp_state = make_label("stdio · 59 个工具", cls="badge")
        title.addWidget(self._auto_mcp_state)
        mcp_lay.addLayout(title)
        mcp_lay.addWidget(make_label(
            "stdio 客户端（Claude Desktop / Cline）仍由客户端拉起进程；"
            "「一键启动」会常驻一个本机 HTTP MCP 服务，Cursor 等支持 URL 的客户端可直接连接。",
            cls="muted",
        ))
        http_row = QHBoxLayout()
        http_row.setSpacing(8)
        self._btn_mcp_http = make_button("一键启动 MCP", self._toggle_mcp_http, cls="primary")
        http_row.addWidget(self._btn_mcp_http)
        self._mcp_url = make_entry("HTTP MCP 地址")
        self._mcp_url.setReadOnly(True)
        self._mcp_url.setPlaceholderText("启动后显示 http://127.0.0.1:<端口>/mcp")
        http_row.addWidget(self._mcp_url, 1)
        http_row.addWidget(make_button("复制 HTTP 配置", self._copy_mcp_http_config))
        mcp_lay.addLayout(http_row)
        lan_row = QHBoxLayout()
        lan_row.setSpacing(8)
        self._mcp_lan_cb = QCheckBox("允许局域网访问（0.0.0.0）")
        self._mcp_lan_cb.setToolTip(
            "绑定所有网卡，局域网内其他主机可用 http://<本机IP>:端口/mcp 连接；"
            "服务没有鉴权，仅限可信网络，不要映射到公网"
        )
        self._mcp_lan_cb.toggled.connect(self._on_mcp_lan_toggled)
        lan_row.addWidget(self._mcp_lan_cb)
        self._mcp_lan_hint = make_label("仅本机访问 127.0.0.1", cls="muted")
        self._mcp_lan_hint.setWordWrap(True)
        lan_row.addWidget(self._mcp_lan_hint, 1)
        mcp_lay.addLayout(lan_row)
        cmd_row = QHBoxLayout()
        cmd_row.setSpacing(8)
        self._mcp_cmd = make_entry("MCP 启动命令")
        self._mcp_cmd.setReadOnly(True)
        self._mcp_cmd.setText(self._mcp_command())
        cmd_row.addWidget(self._mcp_cmd, 1)
        cmd_row.addWidget(make_button("复制命令", self._copy_mcp_command, cls="primary"))
        mcp_lay.addLayout(cmd_row)
        mcp_actions = QHBoxLayout()
        mcp_actions.setSpacing(8)
        self._btn_mcp_test = make_button("MCP 自检", self._mcp_selftest, cls="primary")
        mcp_actions.addWidget(self._btn_mcp_test)
        mcp_actions.addWidget(make_button("复制客户端配置", self._copy_mcp_config))
        self._auto_mcp_hint = make_label("未自检", cls="muted")
        mcp_actions.addWidget(self._auto_mcp_hint, 1)
        mcp_lay.addLayout(mcp_actions)
        self._auto_tools = make_label("", cls="muted")
        mcp_lay.addWidget(self._auto_tools)
        self._auto_log_hint = make_label("调用记录见左侧「MCP 日志」模块，stdio 与 HTTP 都会写入", cls="muted")
        self._auto_log_hint.setWordWrap(True)
        mcp_lay.addWidget(self._auto_log_hint)
        lay.addWidget(mcp)

        emu = make_card()
        emu_lay = QVBoxLayout(emu)
        emu_lay.setContentsMargins(16, 12, 16, 12)
        emu_lay.setSpacing(8)
        emu_title = QHBoxLayout()
        emu_title.setSpacing(8)
        emu_title.addWidget(make_label("模拟器 / 设备准备", cls="cardTitle"))
        emu_title.addStretch()
        self._auto_emu_state = make_label("未检测", cls="muted")
        emu_title.addWidget(self._auto_emu_state)
        emu_lay.addLayout(emu_title)

        path_row = QHBoxLayout()
        path_row.setSpacing(8)
        path_row.addWidget(make_label("emulator", cls="muted"))
        self._emulator_path = make_entry("Android SDK emulator 可执行文件（留空自动检测）")
        self._emulator_path.setText(self._cfg.get("emulator_path", ""))
        self._emulator_path.textChanged.connect(self._emulator_path_changed)
        path_row.addWidget(self._emulator_path, 1)
        path_row.addWidget(make_button("检测", self._detect_emulator))
        path_row.addWidget(make_button("浏览", self._browse_emulator))
        emu_lay.addLayout(path_row)

        avd_row = QHBoxLayout()
        avd_row.setSpacing(8)
        avd_row.addWidget(make_label("AVD", cls="muted"))
        self._avd_combo = QComboBox()
        self._avd_combo.setMinimumWidth(220)
        avd_row.addWidget(self._avd_combo, 1)
        avd_row.addWidget(make_button("刷新 AVD", self._refresh_avds))
        avd_row.addWidget(make_button("安装本地 AVD", self._install_local_avd))
        self._btn_emulator_start = make_button("启动模拟器", self._start_emulator, cls="primary")
        avd_row.addWidget(self._btn_emulator_start)
        self._btn_emulator_stop = make_button("停止模拟器", self._stop_emulator, cls="danger")
        avd_row.addWidget(self._btn_emulator_stop)
        emu_lay.addLayout(avd_row)

        opt_row = QHBoxLayout()
        opt_row.setSpacing(8)
        self._emu_no_window = QCheckBox("无窗口启动")
        opt_row.addWidget(self._emu_no_window)
        self._emu_wipe = QCheckBox("清空 AVD 数据")
        opt_row.addWidget(self._emu_wipe)
        opt_row.addStretch()
        self._auto_emu_log = make_label("启动后会自动等待 sys.boot_completed=1", cls="muted")
        opt_row.addWidget(self._auto_emu_log)
        emu_lay.addLayout(opt_row)

        connect_row = QHBoxLayout()
        connect_row.setSpacing(8)
        connect_row.addWidget(make_label("第三方模拟器", cls="muted"))
        self._connect_addr = make_entry("adb connect 地址，例如 127.0.0.1:7555")
        self._connect_addr.setMinimumWidth(260)
        common = external_emulator_addresses()
        mumu = next((item.get("address", "") for item in common if "MuMu" in item.get("name", "")), "127.0.0.1:7555")
        self._connect_addr.setText(mumu)
        connect_row.addWidget(self._connect_addr, 1)
        connect_row.addWidget(make_button("启动/连接 MuMu", self._mumu_connect, cls="primary"))
        connect_row.addWidget(make_button("adb connect", self._auto_connect))
        connect_row.addWidget(make_button("自动探测", self._probe_emulators))
        self._connect_hint = make_label("MuMu 动态端口 · LDPlayer/BlueStacks :5555 · Nox :62001", cls="muted")
        self._connect_hint.setMaximumWidth(380)
        self._connect_hint.setToolTip(
            "\n".join(f"{item.get('name', '')} {item.get('address', '')}" for item in common)
        )
        connect_row.addWidget(self._connect_hint)
        emu_lay.addLayout(connect_row)

        app_row = QHBoxLayout()
        app_row.setSpacing(8)
        app_row.addWidget(make_label("包名", cls="muted"))
        self._auto_package = make_entry("Android 包名")
        self._auto_package.setText(self._cfg.get("last_package", ""))
        app_row.addWidget(self._auto_package, 1)
        app_row.addWidget(make_button("安装 APK", self._auto_install))
        app_row.addWidget(make_button("启动应用", self._auto_launch))
        app_row.addWidget(make_button("停止应用", self._auto_stop))
        emu_lay.addLayout(app_row)
        lay.addWidget(emu)

        wf = make_card()
        wf_lay = QVBoxLayout(wf)
        wf_lay.setContentsMargins(16, 12, 16, 12)
        wf_lay.setSpacing(6)
        wf_lay.addWidget(make_label("MCP 渗透测试工作流", cls="cardTitle"))
        steps = [
            "① system_status → adb_devices：确认 adb、Frida、设备状态",
            "② emulator_start(avd, wait=true) 或 adb_connect(127.0.0.1:7555)",
            "③ app_install(apk_path) → app_launch(package)",
            "④ capture_start(package)：spawn + http_trace.js + SSL bypass",
            "⑤ 用户操作 App 触发 API；或 ui_dump / ui_tap / ui_text 驱动",
            "⑥ capture_poll(after=cursor) / logcat_poll(after=cursor) 增量取证",
            "⑦ apk_pull(package) → apk_analyze：源码、密钥、证书与导出组件",
        ]
        for step in steps:
            wf_lay.addWidget(make_label(step, cls="muted"))
        wf_lay.addWidget(make_label(
            "仅限自有应用或已获得书面授权的测试；服务端证书固定、Native 校验与强反调试需人工分析。",
            cls="muted",
        ))
        lay.addWidget(wf)
        lay.addStretch()

        self._stack.addWidget(page)
        self._page_map["auto"] = self._stack.count() - 1
        self._refresh_auto_status()
        QTimer.singleShot(300, self._refresh_auto_status)

    def _refresh_auto_status(self) -> None:
        if not hasattr(self, "_auto_tools"):
            return
        if self._mcp_proc is not None and self._mcp_proc.poll() is not None:
            self._on_mcp_http_exited(int(self._mcp_proc.returncode or 0))
        try:
            version = frida_module_version() or "未安装"
        except Exception:
            version = "未安装"
        assets = frida_server_assets()
        asset_text = ", ".join(f"{item.get('abi', '?')} {item.get('version', '?')}" for item in assets) or "缺失"
        self._auto_tools.setText(
            f"Python Frida {version} · frida-server {asset_text} · 项目 adb: {find_adb() or '未找到'}"
        )
        emu = find_emulator(self._cfg.get("emulator_path", ""))
        sdk = project_sdk_root()
        avd_home = project_avd_home()
        local = "本地 SDK 已就绪" if os.path.isdir(os.path.join(sdk, "emulator")) else "本地 SDK 未安装"
        if os.path.isdir(avd_home) and any(name.endswith(".ini") for name in os.listdir(avd_home)):
            local += " · AVD 已创建"
        self._auto_emu_state.setText(f"emulator: {emu} · {local}" if emu else f"未找到 emulator · {local}")

    def _emulator_path_changed(self, text: str) -> None:
        self._cfg["emulator_path"] = text.strip()
        self._save_cfg()

    def _browse_emulator(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "选择 emulator 可执行文件", "", "emulator (*emulator*);;所有文件 (*)")
        if path:
            self._emulator_path.setText(path)
            self._refresh_avds()

    def _detect_emulator(self) -> None:
        path = find_emulator(self._emulator_path.text().strip())
        if not path:
            self._log_add("error", "未找到 emulator；请安装 Android SDK emulator 或填写路径。", "模拟器")
            return
        self._emulator_path.setText(path)
        self._log_add("success", f"emulator: {path}", "模拟器")
        self._refresh_avds()

    def _install_local_avd(self) -> None:
        """Download SDK/emulator/system image and create the AVD in-app.

        Runs the same module the CLI wrapper uses, in a worker thread, so it
        works in source checkouts and in the Windows/macOS bundles alike (a
        frozen build has no ``scripts/`` directory, and a windowed app has no
        console for a terminal to print into).
        """
        sdk_root = app_path("android-sdk")
        avd_home = app_path("android-avd")

        def log_line(message: str) -> None:
            self._q.put({"kind": "log", "level": "info", "msg": message, "tag": "AVD"})

        def worker() -> None:
            set_android_setup_log(log_line)
            try:
                code = run_android_setup(["--sdk-root", sdk_root, "--avd-home", avd_home])
            except SystemExit as exc:  # the module raises SystemExit("...") on hard errors
                code = exc.code if isinstance(exc.code, int) else 1
            finally:
                set_android_setup_log(None)
            if code == 0:
                self._q.put({
                    "kind": "log",
                    "level": "success",
                    "msg": "本地 Android 环境已就绪；点“刷新 AVD”后即可启动。",
                    "tag": "AVD",
                })
            else:
                self._q.put({
                    "kind": "log",
                    "level": "error",
                    "msg": f"本地 AVD 安装未完成（退出码 {code}），请查看上方日志。",
                    "tag": "AVD",
                })

        if self._submit("avd_install", worker):
            self._log_add(
                "info",
                f"开始安装本地 Android 环境到 {sdk_root}（首次约 2-4 GB，进度见日志页）。",
                "AVD",
            )
        else:
            self._log_add("warning", "本地 AVD 安装任务已在运行。", "AVD")

    def _refresh_avds(self) -> None:
        path = self._emulator_path.text().strip()
        self._cfg["emulator_path"] = path
        self._save_cfg()

        def worker():
            exe = find_emulator(path)
            avds = list_avds(exe) if exe else []
            self._q.put({"kind": "avds", "avds": avds, "path": exe})

        self._submit("avds", worker)

    def _on_avds(self, event: dict) -> None:
        avds = event.get("avds", [])
        self._avd_combo.clear()
        for avd in avds:
            self._avd_combo.addItem(avd)
        self._auto_emu_state.setText(f"{len(avds)} 个 AVD · {event.get('path') or '未找到 emulator'}")
        if not avds:
            project_home = project_avd_home()
            project_avds = []
            if os.path.isdir(project_home):
                project_avds = sorted(
                    name[:-4] for name in os.listdir(project_home) if name.endswith(".ini")
                )
            if project_avds:
                active = os.environ.get("ANDROID_AVD_HOME", "")
                detail = f"（当前 ANDROID_AVD_HOME={active}）" if active else ""
                self._log_add(
                    "warn",
                    f"emulator 未列出项目内 AVD {', '.join(project_avds)}{detail}；"
                    "请取消外部 ANDROID_AVD_HOME 或刷新 emulator 路径。",
                    "模拟器",
                )
            else:
                self._log_add(
                    "warn",
                    "没有 AVD；可点“安装本地 AVD”下载到 android-sdk/android-avd，"
                    "或用 Android Studio Device Manager 创建。",
                    "模拟器",
                )

    def _start_emulator(self) -> None:
        avd = self._avd_combo.currentText().strip()
        if not avd:
            self._log_add("error", "请先刷新并选择 AVD。", "模拟器")
            return
        exe = find_emulator(self._emulator_path.text().strip())
        if not exe:
            self._log_add("error", "未找到 emulator 可执行文件。", "模拟器")
            return
        no_window = self._emu_no_window.isChecked()
        wipe = self._emu_wipe.isChecked()
        adb_path = self._adb_path_ent.text().strip()
        protect_serial = self._pending_emulator_serial

        def worker():
            path = find_adb(adb_path)
            cleaned = []
            if path:
                adb = Adb(path)
                cleaned = cleanup_stale_emulators(adb, protect=(protect_serial,))
                for device in adb.devices():
                    if not device.online or not device.serial.startswith("emulator-"):
                        continue
                    running = Adb(path, device.serial)
                    try:
                        name = emulator_avd_name(running)
                    except Exception:
                        name = ""
                    if name != avd:
                        continue
                    try:
                        booted = running.getprop("sys.boot_completed").strip() == "1"
                    except Exception:
                        booted = False
                    if booted:
                        info = running.device_summary()
                        info.update({"serial": device.serial, "avd": avd, "booted": True})
                        self._q.put(
                            {
                                "kind": "emulator_ready",
                                "serial": device.serial,
                                "avd": avd,
                                "booted": True,
                                "info": info,
                                "reused": True,
                                "cleaned": cleaned,
                            }
                        )
                        return
                    info = {
                        "serial": device.serial,
                        "avd": avd,
                        "command": f"复用已运行的 {device.serial}",
                        "process": None,
                        "log_path": os.path.join(ANALYSIS_DIR, "emulator.log"),
                        "booted": False,
                    }
                    self._q.put(
                        {
                            "kind": "emulator_started",
                            "info": info,
                            "avd": avd,
                            "reused": True,
                            "cleaned": cleaned,
                        }
                    )
                    return
            info = start_avd(avd, exe, no_window, wipe, 0, os.path.join(ANALYSIS_DIR, "emulator.log"))
            self._q.put(
                {
                    "kind": "emulator_started",
                    "info": info,
                    "avd": avd,
                    "cleaned": cleaned,
                }
            )

        if self._submit("emulator_start", worker):
            self._auto_emu_log.setText(f"正在启动 {avd}…")
            self._log_add("info", f"启动 AVD {avd}", "模拟器")

    def _on_emulator_started(self, event: dict) -> None:
        info = event.get("info", {})
        self._emulator_process = info.get("process")
        self._emulator_avd = str(event.get("avd") or info.get("avd") or "")
        self._emulator_log_path = str(info.get("log_path") or os.path.join(ANALYSIS_DIR, "emulator.log"))
        serial = str(info.get("serial") or "")
        self._emulator_serial = serial
        self._pending_emulator_serial = serial
        if event.get("cleaned"):
            self._log_add(
                "info",
                f"已清理失效的模拟器连接: {', '.join(event['cleaned'])}",
                "ADB",
            )
        self._auto_emu_log.setText(f"AVD {self._emulator_avd} 已启动 ({serial or '等待 serial'})，等待 boot…")
        action = "复用已运行的模拟器" if event.get("reused") else "模拟器进程已启动"
        self._log_add("success", f"{action}: {info.get('command', '') or serial}", "模拟器")
        QTimer.singleShot(
            1200, lambda serial=serial, avd=self._emulator_avd: self._wait_emulator(serial, avd)
        )

    def _emulator_wait_failure(self, message: str, serial: str = "") -> None:
        self._pending_emulator_serial = ""
        self._q.put(
            {
                "kind": "emulator_wait_failed",
                "message": message,
                "serial": serial,
                "log_path": self._emulator_log_path,
            }
        )

    def _wait_emulator(self, serial: str = "", avd: str = "") -> None:
        path = find_adb(self._adb_path_ent.text().strip())
        if not path:
            self._emulator_wait_failure("未找到 adb，无法等待模拟器启动", serial)
            return
        if not serial:
            self._emulator_wait_failure("启动结果没有返回 serial，无法安全绑定模拟器", serial)
            return

        def worker():
            deadline = time.time() + 180
            proc = self._emulator_process
            log_path = self._emulator_log_path
            while time.time() < deadline:
                poll = getattr(proc, "poll", None) if proc is not None else None
                if callable(poll):
                    code = poll()
                    if code is not None:
                        tail = log_tail(log_path, 20)
                        message = f"emulator 进程已退出 (code {code})"
                        if tail:
                            message += f"\n{tail}"
                        self._emulator_wait_failure(message, serial)
                        return
                try:
                    devices = Adb(path).devices()
                except Exception:
                    devices = []
                online = next(
                    (
                        device
                        for device in devices
                        if device.online and device.serial == serial
                    ),
                    None,
                )
                if online is not None:
                    adb = Adb(path, serial)
                    try:
                        actual_avd = emulator_avd_name(adb)
                    except Exception:
                        actual_avd = ""
                    if avd and actual_avd and actual_avd != avd:
                        self._emulator_wait_failure(
                            f"{serial} 实际是 AVD {actual_avd}，不是请求的 {avd}",
                            serial,
                        )
                        return
                    try:
                        info = wait_for_boot(
                            adb,
                            max(1, int(deadline - time.time())),
                            process=proc,
                            log_path=log_path,
                        )
                    except EmulatorError as exc:
                        self._emulator_wait_failure(str(exc), serial)
                        return
                    except Exception as exc:
                        self._emulator_wait_failure(
                            f"{type(exc).__name__}: {exc}",
                            serial,
                        )
                        return
                    self._q.put(
                        {
                            "kind": "emulator_ready",
                            "serial": serial,
                            "avd": avd,
                            "booted": True,
                            "info": info,
                        }
                    )
                    return
                time.sleep(2)
            tail = log_tail(log_path, 20)
            message = f"180 秒内 {serial} 未完成 boot"
            if tail:
                message += f"\n{tail}"
            self._emulator_wait_failure(message, serial)

        self._submit("emulator_wait", worker)

    def _stop_emulator(self) -> None:
        serial = self._serial
        if not serial.startswith("emulator-"):
            serial = self._emulator_serial
        if not serial.startswith("emulator-"):
            self._log_add("error", "当前选中的不是本地 AVD，不能使用 emu kill。", "模拟器")
            return

        def worker():
            adb = Adb(self._adb_path_ent.text().strip(), serial)
            output = stop_emulator(adb, serial)
            self._q.put({"kind": "emulator_stopped", "serial": serial, "output": output})

        self._submit("emulator_stop", worker)

    def _connect_adb_from_control(self) -> None:
        self._connect_adb(self._adb_connect_ent.text(), "ADB")

    def _connect_adb(self, address: str, tag: str = "ADB") -> None:
        address = (address or "").strip()
        if not address:
            self._log_add("warning", "请输入 ADB 地址，例如 127.0.0.1:7555", tag)
            return
        if ":" not in address:
            self._log_add("warning", f"ADB 地址需要包含端口: {address}", tag)
            return
        self._cfg["adb_connect_addr"] = address
        self._save_cfg()
        path = self._adb_path_ent.text().strip()
        self._log_add("info", f"正在连接 ADB: {address}…", tag)

        def worker():
            results = probe_external_emulators(
                Adb(path),
                [{"name": address, "address": address, "kind": "tcp"}],
                wait=10,
            )
            result = results[0] if results else {"ok": False, "message": "无效地址"}
            self._q.put(
                {
                    "kind": "auto_connected",
                    "address": address,
                    "output": result.get("message", ""),
                    "ok": bool(result.get("ok")),
                    "serial": result.get("serial", ""),
                }
            )

        self._submit("auto_connect", worker)

    def _auto_connect(self) -> None:
        self._connect_adb(self._connect_addr.text().strip(), "模拟器")

    def _mumu_connect(self) -> None:
        cli = find_mumu_cli()
        if not cli:
            self._log_add(
                "error",
                "未找到 MuMu 的 mumu-cli.exe。请确认已安装 MuMu 15，"
                "或设置环境变量 MUMU_CLI 指向 nx_main\\mumu-cli.exe。",
                "MuMu",
            )
            return
        adb_path = self._adb_path_ent.text().strip()
        self._log_add("info", f"正在通过 {cli} 检查/启动 MuMu…", "MuMu")

        def worker():
            try:
                result = prepare_instance(cli, adb_path, timeout=120)
                device = result["device"]
                self._q.put(
                    {
                        "kind": "mumu_ready",
                        "address": result["address"],
                        "launched": result["launched"],
                        "name": result["instance"].get("name", "MuMu"),
                        "android": result["instance"].get("android_version", ""),
                        "model": getattr(device, "model", ""),
                    }
                )
            except Exception as exc:
                self._q.put({"kind": "mumu_failed", "message": str(exc) or type(exc).__name__})

        if self._submit("mumu_connect", worker):
            self._log_add("info", "MuMu 已启动时会直接读取动态 ADB 端口并连接。", "MuMu")

    def _on_mumu_ready(self, event: dict) -> None:
        address = str(event.get("address", ""))
        if not address:
            return
        self._connect_addr.setText(address)
        self._cfg["device_serial"] = address
        self._save_cfg()
        name = event.get("name", "MuMu")
        android = event.get("android", "")
        model = event.get("model", "")
        action = "已启动并连接" if event.get("launched") else "已连接运行中的实例"
        self._log_add(
            "success",
            f"{name} {action}: {address}"
            + (f" · Android {android}" if android else "")
            + (f" · {model}" if model else ""),
            "MuMu",
        )
        self._refresh_devices()

    def _probe_emulators(self) -> None:
        path = self._adb_path_ent.text().strip()

        def worker():
            results = probe_external_emulators(Adb(path))
            self._q.put({"kind": "emulators_probed", "results": results})

        if self._submit("emulator_probe", worker):
            self._log_add("info", "正在探测 MuMu / LDPlayer / Nox / BlueStacks 的 ADB 端口…", "模拟器")

    def _on_emulators_probed(self, event: dict) -> None:
        results = event.get("results") or []
        online = [item for item in results if item.get("ok")]
        if online:
            detail = ", ".join(f"{item.get('name')} {item.get('address')}" for item in online)
            self._log_add("success", f"已连接模拟器: {detail}", "模拟器")
            self._refresh_devices()
            return
        tried = ", ".join(str(item.get("address")) for item in results) or "无"
        self._log_add(
            "warning",
            f"未发现可连接的第三方模拟器（已尝试 {tried}）。请先启动模拟器并开启 ADB 调试。",
            "模拟器",
        )

    def _auto_install(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "选择 APK", "", "Android 包 (*.apk *.apks);;所有文件 (*)")
        if not path:
            return
        if not self._serial:
            self._log_add("error", "请先选择 adb 设备。", "模拟器")
            return
        adb = Adb(self._adb_path_ent.text().strip(), self._serial)

        def worker():
            output = install_apk(adb, path)
            self._q.put({"kind": "auto_installed", "apk": path, "output": output})

        self._submit("auto_install", worker)

    def _auto_launch(self) -> None:
        package = self._auto_package.text().strip()
        if not valid_package(package):
            self._log_add("error", "请输入有效包名。", "模拟器")
            return
        adb = Adb(self._adb_path_ent.text().strip(), self._serial)

        def worker():
            output = adb.start_app(package)
            pid = adb.pidof(package)
            foreground = adb.foreground_package()
            self._q.put({"kind": "app_launched", "package": package, "output": output,
                         "pid": pid, "foreground": foreground})

        self._submit("auto_launch", worker)

    def _auto_stop(self) -> None:
        package = self._auto_package.text().strip()
        if not valid_package(package):
            return
        adb = Adb(self._adb_path_ent.text().strip(), self._serial)

        def worker():
            adb.force_stop(package)
            self._q.put({"kind": "app_stopped", "package": package})

        self._submit("auto_stop", worker)

    def _copy_mcp_command(self) -> None:
        QApplication.clipboard().setText(self._mcp_command())
        self._log_add("success", "MCP 启动命令已复制到剪贴板", "MCP")

    def _copy_mcp_config(self) -> None:
        QApplication.clipboard().setText(self._mcp_client_config())
        self._log_add("success", "MCP stdio JSON 配置已复制到剪贴板（Claude Desktop / Cline）", "MCP")

    def _mcp_http_config(self) -> str:
        if self._mcp_http_url:
            url = self._mcp_http_url
        else:
            host = self._mcp_bind_host()
            url = f"http://{self._mcp_client_host(host)}:8765/mcp"
        config = {"mcpServers": {"badger": {"url": url}}}
        return json.dumps(config, ensure_ascii=False, indent=2)

    def _mcp_bind_host(self) -> str:
        checkbox = getattr(self, "_mcp_lan_cb", None)
        return "0.0.0.0" if checkbox is not None and checkbox.isChecked() else "127.0.0.1"

    @staticmethod
    def _lan_ip() -> str:
        """Best-effort primary LAN address; no packets are sent."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(("8.8.8.8", 80))
                candidate = str(sock.getsockname()[0])
            if candidate and not candidate.startswith("127."):
                return candidate
        except OSError:
            pass
        return "127.0.0.1"

    def _mcp_client_host(self, bind_host: str) -> str:
        return self._lan_ip() if bind_host == "0.0.0.0" else "127.0.0.1"

    def _on_mcp_lan_toggled(self, checked: bool) -> None:
        if not hasattr(self, "_mcp_lan_hint"):
            return
        if checked:
            self._mcp_lan_hint.setText(
                f"绑定 0.0.0.0，客户端用 http://{self._lan_ip()}:<端口>/mcp；"
                "无鉴权，仅限可信局域网，首次需在防火墙放行"
            )
            if not self._mcp_http_url and hasattr(self, "_mcp_url"):
                self._mcp_url.setPlaceholderText(f"启动后显示 http://{self._lan_ip()}:<端口>/mcp")
        else:
            self._mcp_lan_hint.setText("仅本机访问 127.0.0.1")
            if not self._mcp_http_url and hasattr(self, "_mcp_url"):
                self._mcp_url.setPlaceholderText("启动后显示 http://127.0.0.1:<端口>/mcp")

    def _copy_mcp_http_config(self) -> None:
        QApplication.clipboard().setText(self._mcp_http_config())
        self._log_add("success", "HTTP MCP 配置已复制（Cursor 等支持 URL 的客户端）", "MCP")

    @staticmethod
    def _find_free_port(host: str = "127.0.0.1") -> int:
        for port in range(8765, 8796):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                try:
                    sock.bind((host, port))
                except OSError:
                    continue
                return port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((host, 0))
            return int(sock.getsockname()[1])

    def _mcp_log_tail(self, lines: int = 12) -> str:
        try:
            with open(self._mcp_log_path, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read().splitlines()
            return "\n".join(content[-lines:])
        except OSError:
            return ""

    # ── MCP 日志页 ────────────────────────────────────────────────

    def _clear_mcp_console(self) -> None:
        view = getattr(self, "_mcp_console", None)
        if not isinstance(view, LogView):
            return
        view.clear_all()
        self._mcp_console_pending = ""
        try:
            self._mcp_console_offset = os.path.getsize(self._mcp_activity_path)
        except OSError:
            self._mcp_console_offset = 0
        view.add("info", "日志视图已清空，后续调用继续追加（文件未删除）", "MCP")

    def _open_mcp_log(self) -> None:
        path = self._mcp_activity_path
        if not os.path.isfile(path):
            self._log_add("info", f"MCP 日志尚未生成: {path}", "MCP")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _open_mcp_process_log(self) -> None:
        path = self._mcp_log_path
        if not os.path.isfile(path):
            self._log_add("info", f"MCP 进程输出尚未生成: {path}", "MCP")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _update_mcp_log_hint(self, size: int = -1) -> None:
        label = getattr(self, "_mcp_log_hint", None)
        if not isinstance(label, QLabel):
            return
        if size < 0:
            try:
                size = os.path.getsize(self._mcp_activity_path)
            except OSError:
                size = 0
        label.setText(
            f"{self._mcp_activity_path} · {size} B · "
            f"server stderr: {self._mcp_log_path}"
        )

    def _mcp_console_line(self, text: str) -> None:
        view = getattr(self, "_mcp_console", None)
        if not isinstance(view, LogView):
            return
        line = mcp_strip_prefix(text)
        if not line:
            return
        view.add(mcp_level_of(line), line, "MCP")

    def _prime_mcp_console(self) -> None:
        """Show the newest slice of the activity log so past calls are visible."""
        view = getattr(self, "_mcp_console", None)
        if not isinstance(view, LogView):
            return
        path = self._mcp_activity_path
        try:
            size = os.path.getsize(path)
        except OSError:
            self._update_mcp_log_hint(0)
            return
        if not size:
            self._update_mcp_log_hint(0)
            return
        start = max(0, size - 64 * 1024)
        try:
            with open(path, "rb") as handle:
                handle.seek(start)
                chunk = handle.read()
        except OSError:
            self._update_mcp_log_hint(size)
            return
        text = chunk.decode("utf-8", "replace")
        if start and "\n" in text:
            text = text.split("\n", 1)[1]
        self._mcp_console_offset = size
        self._mcp_console_pending = ""
        for line in text.splitlines()[-200:]:
            self._mcp_console_line(line)
        self._update_mcp_log_hint(size)

    def _pump_mcp_console(self) -> None:
        """Tail analysis/mcp.log; every mcp_server process appends to it."""
        view = getattr(self, "_mcp_console", None)
        if not isinstance(view, LogView):
            return
        path = self._mcp_activity_path
        try:
            size = os.path.getsize(path)
        except OSError:
            return
        if size < self._mcp_console_offset:
            # Rotation rewrote the file; restart from the beginning.
            self._mcp_console_offset = 0
            self._mcp_console_pending = ""
        if size == self._mcp_console_offset:
            return
        try:
            with open(path, "rb") as handle:
                handle.seek(self._mcp_console_offset)
                chunk = handle.read(256 * 1024)
        except OSError:
            return
        if not chunk:
            return
        self._mcp_console_offset += len(chunk)
        text = self._mcp_console_pending + chunk.decode("utf-8", "replace")
        lines = text.split("\n")
        self._mcp_console_pending = lines.pop()
        for line in lines[:300]:
            self._mcp_console_line(line)
        if len(lines) > 300:
            self._mcp_console_pending = "\n".join(lines[300:]) + "\n" + self._mcp_console_pending
        self._update_mcp_log_hint(size)

    def _toggle_mcp_http(self) -> None:
        if self._mcp_proc is not None and self._mcp_proc.poll() is None:
            self._stop_mcp_http()
        else:
            self._start_mcp_http()

    def _start_mcp_http(self) -> None:
        if self._mcp_proc is not None and self._mcp_proc.poll() is None:
            return
        bind_host = self._mcp_bind_host()
        port = self._find_free_port(bind_host)
        command = self._mcp_launch() + ["--http", f"{bind_host}:{port}"]
        url = f"http://{self._mcp_client_host(bind_host)}:{port}/mcp"
        if hasattr(self, "_mcp_lan_cb"):
            self._mcp_lan_cb.setEnabled(False)
        os.makedirs(ANALYSIS_DIR, exist_ok=True)
        self._mcp_log_path = os.path.join(ANALYSIS_DIR, "mcp_server.log")
        self._mcp_start_generation += 1
        generation = self._mcp_start_generation
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUNBUFFERED"] = "1"
        env["BADGER_MCP_LOG"] = self._mcp_activity_path
        try:
            with open(self._mcp_log_path, "w", encoding="utf-8", errors="replace") as log:
                proc = subprocess.Popen(
                    command,
                    cwd=BASE_DIR,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    creationflags=flags,
                    env=env,
                )
        except OSError as exc:
            self._log_add("error", f"启动 MCP HTTP 失败: {exc}", "MCP")
            self._reset_mcp_http("启动失败")
            return
        self._mcp_proc = proc
        self._mcp_http_url = url
        self._btn_mcp_http.setEnabled(False)
        self._btn_mcp_http.setText("启动中…")
        self._auto_mcp_state.setText("HTTP 启动中…")
        self._auto_mcp_hint.setText(f"等待 {url} 就绪…")
        self._mcp_url.setText(url)
        exposure = "，绑定 0.0.0.0（无鉴权，仅限可信局域网）" if bind_host == "0.0.0.0" else ""
        self._log_add("info", f"启动 MCP HTTP 服务: {url}{exposure}（pid {proc.pid}）", "MCP")

        def worker() -> None:
            deadline = time.time() + 10.0
            health = f"http://127.0.0.1:{port}/health"
            while time.time() < deadline:
                if proc.poll() is not None:
                    self._q.put(
                        {
                            "kind": "mcp_http_failed",
                            "generation": generation,
                            "error": f"MCP 进程提前退出（{proc.returncode}）",
                            "log": self._mcp_log_tail(),
                        }
                    )
                    return
                try:
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    with opener.open(health, timeout=0.5) as response:
                        payload = json.load(response)
                    self._q.put(
                        {
                            "kind": "mcp_http_started",
                            "generation": generation,
                            "pid": proc.pid,
                            "url": url,
                            "tools": int(payload.get("tools", 0)),
                        }
                    )
                    return
                except Exception:
                    time.sleep(0.2)
            self._q.put(
                {
                    "kind": "mcp_http_failed",
                    "generation": generation,
                    "error": "等待 HTTP 端口就绪超时",
                    "log": self._mcp_log_tail(),
                }
            )

        threading.Thread(target=worker, name="mcp-http-ready", daemon=True).start()

    def _stop_mcp_http(self, silent: bool = False) -> None:
        self._mcp_start_generation += 1
        proc = self._mcp_proc
        self._mcp_proc = None
        if proc is not None and proc.poll() is None:
            terminate_process_tree(proc)
        if not silent:
            self._log_add("info", "MCP HTTP 服务已停止", "MCP")
        self._reset_mcp_http("已停止")

    def _reset_mcp_http(self, state: str = "未启动") -> None:
        self._mcp_http_url = ""
        self._mcp_url.clear()
        if hasattr(self, "_mcp_lan_cb"):
            self._mcp_lan_cb.setEnabled(True)
            self._on_mcp_lan_toggled(self._mcp_lan_cb.isChecked())
        if hasattr(self, "_btn_mcp_http"):
            self._btn_mcp_http.setEnabled(True)
            self._btn_mcp_http.setText("一键启动 MCP")
        if hasattr(self, "_auto_mcp_state"):
            self._auto_mcp_state.setText("stdio · 59 个工具" if state == "未启动" else state)
        if hasattr(self, "_auto_mcp_hint"):
            self._auto_mcp_hint.setText("HTTP 未启动")

    def _on_mcp_http_started(self, event: dict) -> None:
        if int(event.get("generation", 0)) != self._mcp_start_generation:
            return
        count = int(event.get("tools", 0))
        url = str(event.get("url", ""))
        self._mcp_http_url = url
        self._mcp_url.setText(url)
        self._btn_mcp_http.setEnabled(True)
        self._btn_mcp_http.setText("停止 MCP")
        self._auto_mcp_state.setText(f"HTTP 运行中 · {count} 个工具")
        self._auto_mcp_hint.setText(f"{url} · pid {event.get('pid', '')}")
        self._log_add(
            "success",
            f"MCP HTTP 已就绪: {url}，{count} 个工具。Cursor 等客户端可直接使用该 URL。",
            "MCP",
        )

    def _on_mcp_http_failed(self, event: dict) -> None:
        if int(event.get("generation", 0)) != self._mcp_start_generation:
            return
        self._stop_mcp_http(silent=True)
        self._auto_mcp_state.setText("HTTP 启动失败")
        detail = str(event.get("error", "启动失败"))
        log_tail = str(event.get("log", "")).strip()
        self._log_add("error", f"{detail}\n{log_tail}" if log_tail else detail, "MCP")

    def _on_mcp_http_exited(self, code: int) -> None:
        if self._mcp_proc is None:
            return
        self._mcp_proc = None
        self._mcp_start_generation += 1
        self._reset_mcp_http("HTTP 已退出")
        self._auto_mcp_hint.setText(f"进程退出码 {code} · 日志 {self._mcp_log_path}")
        self._log_add("error", f"MCP HTTP 进程已退出（{code}），见 {self._mcp_log_path}", "MCP")

    def _mcp_selftest(self) -> None:
        command = self._mcp_launch()
        self._auto_mcp_state.setText("自检中…")
        self._auto_mcp_hint.setText("正在启动 stdio 子进程并握手…")
        self._log_add("info", f"MCP 自检: {subprocess.list2cmdline(command)}", "MCP")

        def worker():
            result = mcp_probe(command, BASE_DIR)
            self._q.put({"kind": "mcp_selftest", "result": result})

        if not self._submit("mcp_test", worker):
            self._auto_mcp_hint.setText("自检已在运行")
            return
        self._btn_mcp_test.setEnabled(False)

    def _on_mcp_selftest(self, event: dict) -> None:
        self._btn_mcp_test.setEnabled(True)
        result = event.get("result", {})
        count = int(result.get("tools", 0))
        if self._mcp_proc is not None and self._mcp_proc.poll() is None and self._mcp_http_url:
            self._auto_mcp_state.setText(f"HTTP 运行中 · {count} 个工具")
            self._auto_mcp_hint.setText(f"{self._mcp_http_url} · pid {self._mcp_proc.pid}")
        else:
            self._auto_mcp_state.setText(f"自检通过 · {count} 个工具")
            self._auto_mcp_hint.setText(
                f"{result.get('server', 'Badger')} {result.get('version', '')} · "
                f"协议 {result.get('protocol', '')} · 仅本次自检进程"
            )
        self._log_add(
            "success",
            f"MCP 握手成功：{count} 个工具，协议 {result.get('protocol', '')}，"
            f"服务 {result.get('server', '')} {result.get('version', '')}",
            "MCP",
        )

    # ──────────────────────────────────────────────────────────────
    # Logcat
    # ──────────────────────────────────────────────────────────────

    def _build_logcat(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        bar = make_card()
        bar_lay = QVBoxLayout(bar)
        bar_lay.setContentsMargins(14, 10, 14, 10)
        bar_lay.setSpacing(8)

        row1 = QHBoxLayout()
        row1.setSpacing(8)
        row1.addWidget(make_label("Tag", cls="muted"))
        self._logcat_tag = make_entry("精确 Tag（可留空）")
        self._logcat_tag.setMaximumWidth(190)
        row1.addWidget(self._logcat_tag)
        row1.addWidget(make_label("文本", cls="muted"))
        self._logcat_text = make_entry("包含文本（可留空）")
        self._logcat_text.setMaximumWidth(220)
        row1.addWidget(self._logcat_text)
        row1.addWidget(make_label("级别", cls="muted"))
        self._logcat_level = QComboBox()
        self._logcat_level.addItems(["V", "D", "I", "W", "E", "F"])
        self._logcat_level.setCurrentText(self._cfg.get("logcat_level", "V"))
        row1.addWidget(self._logcat_level)
        self._logcat_pid_cb = QCheckBox("仅当前目标 PID")
        self._logcat_pid_cb.setChecked(True)
        row1.addWidget(self._logcat_pid_cb)
        row1.addStretch()
        self._btn_logcat_start = make_button("▶ 开始", self._start_logcat, cls="primary")
        row1.addWidget(self._btn_logcat_start)
        self._btn_logcat_stop = make_button("■ 停止", self._stop_logcat, cls="danger")
        self._btn_logcat_stop.setEnabled(False)
        row1.addWidget(self._btn_logcat_stop)
        row1.addWidget(make_button("清空", self._clear_logcat))
        row1.addWidget(make_button("导出", self._export_logcat))
        bar_lay.addLayout(row1)

        row2 = QHBoxLayout()
        self._logcat_status = make_label("未启动", cls="muted")
        row2.addWidget(self._logcat_status)
        row2.addStretch()
        row2.addWidget(make_label("格式: time pid tid level tag: message", cls="muted"))
        bar_lay.addLayout(row2)
        lay.addWidget(bar)

        self._logcat_view = LogView(self._theme_name)
        self._logcat_view.setPlaceholderText("Logcat 输出会显示在这里")
        lay.addWidget(self._logcat_view, 1)

        self._stack.addWidget(page)
        self._page_map["logcat"] = self._stack.count() - 1

    # ──────────────────────────────────────────────────────────────
    # Runtime logs
    # ──────────────────────────────────────────────────────────────

    def _build_logs(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        bar = make_card()
        bar_lay = QHBoxLayout(bar)
        bar_lay.setContentsMargins(14, 10, 14, 10)
        bar_lay.setSpacing(8)
        bar_lay.addWidget(make_label("最低级别", cls="muted"))
        self._log_level_combo = QComboBox()
        for label, level in (
            ("全部", "debug"),
            ("信息", "info"),
            ("警告", "warning"),
            ("错误", "error"),
        ):
            self._log_level_combo.addItem(label, level)
        self._log_level_combo.currentIndexChanged.connect(self._log_level_changed)
        bar_lay.addWidget(self._log_level_combo)
        bar_lay.addStretch()
        bar_lay.addWidget(make_button("复制全部", self._copy_logs))
        bar_lay.addWidget(make_button("导出", self._export_logs))
        bar_lay.addWidget(make_button("清空", self._clear_logs, cls="danger"))
        lay.addWidget(bar)

        self._log_view = LogView(self._theme_name)
        lay.addWidget(self._log_view, 1)

        self._stack.addWidget(page)
        self._page_map["logs"] = self._stack.count() - 1

    def _build_mcp_log(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 16, 24, 16)
        lay.setSpacing(10)

        bar = make_card()
        bar_lay = QHBoxLayout(bar)
        bar_lay.setContentsMargins(14, 10, 14, 10)
        bar_lay.setSpacing(8)
        bar_lay.addWidget(make_label("MCP 工具调用", cls="cardTitle"))
        bar_lay.addWidget(make_label("握手与每次调用实时追加，stdio / HTTP 均记录", cls="muted"))
        bar_lay.addStretch()
        bar_lay.addWidget(make_button("清空", self._clear_mcp_console))
        bar_lay.addWidget(make_button("打开日志", self._open_mcp_log))
        bar_lay.addWidget(make_button("打开进程输出", self._open_mcp_process_log))
        lay.addWidget(bar)

        self._mcp_console = LogView(self._theme_name)
        self._mcp_console.setPlaceholderText(
            "等待 MCP 调用… 客户端自行拉起的 mcp_server 也会写入这里"
        )
        lay.addWidget(self._mcp_console, 1)

        self._mcp_log_hint = make_label("", cls="muted")
        self._mcp_log_hint.setWordWrap(True)
        lay.addWidget(self._mcp_log_hint)

        self._stack.addWidget(page)
        self._page_map["mcp"] = self._stack.count() - 1

    # ──────────────────────────────────────────────────────────────
    # Device / package actions
    # ──────────────────────────────────────────────────────────────

    def _submit(self, name: str, fn) -> bool:
        if name in self._busy:
            return False
        self._busy.add(name)
        self._update_buttons()

        def runner():
            try:
                fn()
            except AdbError as exc:
                self._q.put({"kind": "error", "scope": name, "message": str(exc)})
            except FridaError as exc:
                self._q.put({"kind": "error", "scope": name, "message": str(exc)})
            except AutomationError as exc:
                self._q.put({"kind": "error", "scope": name, "message": str(exc)})
            except Exception as exc:
                self._q.put({
                    "kind": "error",
                    "scope": name,
                    "message": f"{type(exc).__name__}: {exc}",
                    "traceback": traceback.format_exc(),
                })
            finally:
                self._q.put({"kind": "busy", "name": name, "active": False})

        threading.Thread(target=runner, name=f"badger-{name}", daemon=True).start()
        return True

    def _refresh_devices(self, persist: bool = True) -> None:
        path = self._adb_path_ent.text().strip()
        if persist:
            self._cfg["adb_path"] = path
            self._save_cfg()

        pending = self._pending_emulator_serial

        def worker():
            adb = Adb(path)
            cleaned = cleanup_stale_emulators(adb, protect=(pending,))
            devices = adb.devices()
            self._q.put({"kind": "devices", "devices": devices, "cleaned": cleaned})

        self._submit("devices", worker)

    def _poll_devices(self) -> None:
        if self._session_active or "devices" in self._busy:
            return
        if hasattr(self, "_adb_path_ent") and self._adb_path_ent.hasFocus():
            return
        self._refresh_devices(persist=False)

    def _clear_package_cache(self) -> None:
        self._packages = []
        if hasattr(self, "_app_table"):
            self._app_table.setRowCount(0)
        if hasattr(self, "_app_count"):
            self._app_count.setText("0 个应用")

    def _device_changed(self, index: int = -1) -> None:
        data = self._device_combo.currentData()
        raw_serial = data.get("serial", "") if isinstance(data, dict) else ""
        state = data.get("state", "") if isinstance(data, dict) else ""
        online = bool(raw_serial and state == "device")
        old_serial = self._serial
        was_online = self._device_online
        self._serial = raw_serial if online else ""
        self._device_online = online
        if self._serial and self._cfg.get("device_serial") != self._serial:
            self._cfg["device_serial"] = self._serial
            self._save_cfg()
        self._adb = Adb(self._adb_path_ent.text().strip(), self._serial)
        self._current_pid = None
        self._foreground = ""
        if old_serial != self._serial:
            self._clear_package_cache()
        if self._session_active:
            self._update_buttons()
            return
        if not online:
            self._device_summary = {}
            self._last_frida_msg = ""
            self._sb_device.setText("未连接设备")
            if raw_serial:
                status_text = state or "offline"
                info_text = f"{raw_serial} · {status_text}"
            elif self._devices:
                status_text = "无在线设备"
                info_text = f"无在线设备（{len(self._devices)} 台离线）"
            else:
                status_text = "未发现设备"
                info_text = "未发现设备"
            self._device_info_lbl.setText(info_text)
            self._set_status("adb", False, f"ADB 设备: {status_text}")
            self._set_status("frida", None, "Frida 连接: 未连接")
            self._set_status("app", None, "应用会话: 未启动")
            self._session_detail.setText("")
            self._update_buttons()
            return
        self._sb_device.setText(data.get("label", "") or self._serial)
        self._device_info_lbl.setText(f"{self._serial} · 正在读取设备信息…")
        self._set_status("adb", True, f"ADB 设备: {self._serial}")
        self._update_buttons()
        if not was_online or old_serial != self._serial:
            self._refresh_device_info()

    def _refresh_device_info(self) -> None:
        if not self._serial:
            return
        adb = Adb(self._adb_path_ent.text().strip(), self._serial)
        serial = self._serial
        package = self._package_value()

        def worker():
            summary = adb.device_summary()
            frida_ok, frida_msg = adb.frida_server()
            pid = adb.pidof(package)
            foreground = adb.foreground_package()
            self._q.put({
                "kind": "device_info",
                "serial": serial,
                "package": package,
                "summary": summary,
                "frida_ok": frida_ok,
                "frida_msg": frida_msg,
                "pid": pid,
                "foreground": foreground,
            })

        self._submit("device_info", worker)

    def _load_packages(self, force: bool = False) -> None:
        if not self._device_online or not self._serial:
            self._log_add("warning", "请先选择在线设备，再加载应用列表。", "ADB")
            return
        if self._packages and not force:
            self._fill_package_choices()
            return
        serial = self._serial
        adb = Adb(self._adb_path_ent.text().strip(), serial)
        include_system = self._app_system_cb.isChecked()

        def worker():
            packages = adb.list_packages(include_system=include_system)
            foreground = adb.foreground_package()
            self._q.put({
                "kind": "apps",
                "serial": serial,
                "apps": packages,
                "foreground": foreground,
            })

        self._submit("apps", worker)

    def _on_devices(self, event: dict) -> None:
        devices = event.get("devices", [])
        cleaned = event.get("cleaned") or []
        self._devices = devices
        online = [d for d in devices if d.online]
        previous = self._last_device_sig or ()
        signature = tuple((d.serial, d.state) for d in devices)
        changed = signature != self._last_device_sig
        self._last_device_sig = signature
        self._last_devices_error = ""
        cleaned_sig = tuple(cleaned)
        if cleaned and cleaned_sig != self._last_cleaned_emulators:
            self._log_add(
                "info",
                f"已清理失效的模拟器连接: {', '.join(cleaned)}（进程已退出，ADB 缓存已清除）",
                "ADB",
            )
        self._last_cleaned_emulators = cleaned_sig
        self._device_combo.blockSignals(True)
        self._device_combo.clear()
        if not online:
            self._device_combo.addItem(
                f"无在线设备（{len(devices)} 台离线）" if devices else "未发现设备",
                {"serial": "", "state": "", "label": "", "model": ""},
            )
        pending = self._pending_emulator_serial
        if pending and not any(device.serial == pending for device in devices):
            self._device_combo.addItem(
                f"{pending}  ·  等待 ADB 注册",
                {"serial": pending, "state": "starting", "label": pending, "model": ""},
            )
        for device in devices:
            label = device.label if hasattr(device, "label") else f"{device.serial} ({device.state})"
            self._device_combo.addItem(label, {
                "serial": device.serial,
                "state": device.state,
                "label": device.label,
                "model": device.model,
            })
        target = self._cfg.get("device_serial", "")
        selected = -1
        for index in range(self._device_combo.count()):
            data = self._device_combo.itemData(index)
            if data and data.get("serial") == target and data.get("state") == "device":
                selected = index
                break
        if selected < 0:
            for index in range(self._device_combo.count()):
                data = self._device_combo.itemData(index)
                if data and data.get("state") == "device":
                    selected = index
                    break
        old_serial = self._serial
        auto_serial = ""
        target_device = next((device for device in online if device.serial == target), None)
        if target_device is None or not target_device.serial.startswith("emulator-"):
            for device in online:
                if (
                    device.serial.startswith("emulator-")
                    and (device.serial, "device") not in previous
                ):
                    auto_serial = device.serial
                    break
        if auto_serial:
            for index in range(self._device_combo.count()):
                data = self._device_combo.itemData(index)
                if data and data.get("serial") == auto_serial:
                    selected = index
                    break
        self._device_combo.setCurrentIndex(selected if selected >= 0 else 0)
        self._device_combo.blockSignals(False)
        self._device_changed()
        self._adbspy_sync_devices()
        if auto_serial and auto_serial != old_serial:
            self._log_add("success", f"检测到模拟器 {auto_serial}，已自动切换设备", "ADB")

        if not devices:
            if changed:
                if pending:
                    self._log_add(
                        "info",
                        f"模拟器 {pending} 已启动，等待它注册到 adb devices…",
                        "ADB",
                    )
                else:
                    self._log_add("warning", "未发现 ADB 设备。请确认 USB 调试已开启、驱动已安装。", "ADB")
            return
        if not online:
            if changed:
                self._log_offline_devices(devices)
            return
        selected_serial = self._serial or online[0].serial
        if changed:
            self._log_add("success", f"发现 {len(online)} 台在线设备，已选择 {selected_serial}", "ADB")

    def _log_offline_devices(self, devices: list) -> None:
        serials = ", ".join(device.serial for device in devices[:3])
        emulators = [device for device in devices if device.serial.startswith("emulator-")]
        if len(emulators) == len(devices):
            self._log_add(
                "warning",
                f"检测到离线模拟器 {serials}；模拟器可能已停止，请刷新设备列表或重新启动模拟器。",
                "ADB",
            )
            return
        states = ", ".join(sorted({device.state or "unknown" for device in devices}))
        self._log_add(
            "warning",
            f"检测到 {len(devices)} 台设备，但状态为 {states}；请解锁手机并确认 USB 调试授权。",
            "ADB",
        )

    def _on_device_info(self, event: dict) -> None:
        if event.get("serial") != self._serial:
            return
        summary = event.get("summary", {})
        model = summary.get("model", "") or "Android"
        android = summary.get("android", "")
        abi = summary.get("abi", "")
        text = f"{model} · Android {android} · {abi}".strip(" ·")
        self._device_info_lbl.setText(text)
        self._sb_device.setText(f"{model}\n{self._serial}")
        self._device_summary = summary
        frida_ok = event.get("frida_ok")
        frida_msg = event.get("frida_msg", "")
        self._frida_server_label = frida_msg
        if frida_msg != self._last_frida_msg:
            self._last_frida_msg = frida_msg
            if frida_ok:
                self._log_add("success", f"frida-server: {frida_msg}", "Frida")
            else:
                self._log_add("warning", f"frida-server: {frida_msg}", "Frida")
        if event.get("package") == self._package_value():
            self._current_pid = event.get("pid")
        self._foreground = event.get("foreground", "")
        self._update_session_detail()

    def _fill_package_choices(self) -> None:
        packages = sorted({p.package for p in self._packages})
        for combo in (self._package_combo, self._analysis_package):
            current = combo.currentText().strip()
            combo.blockSignals(True)
            combo.clear()
            combo.addItems(packages)
            if current:
                combo.setCurrentText(current)
            combo.blockSignals(False)

    def _on_apps(self, event: dict) -> None:
        if event.get("serial") and event.get("serial") != self._serial:
            return
        self._packages = event.get("apps", [])
        self._foreground = event.get("foreground", "")
        self._fill_package_choices()
        self._render_apps()
        self._log_add("info", f"已加载 {len(self._packages)} 个应用", "ADB")

    @staticmethod
    def _app_time_text(value: str) -> str:
        text = str(value or "").strip()
        if not text:
            return "-"
        try:
            return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").strftime("%Y-%m-%d %H:%M")
        except ValueError:
            return text

    def _render_apps(self) -> None:
        if not hasattr(self, "_app_table"):
            return
        needle = self._app_filter.text().strip().lower() if hasattr(self, "_app_filter") else ""
        rows = []
        for package in self._packages:
            haystack = (
                f"{package.package} {package.version_name} {package.apk_path} "
                f"{package.install_time} {package.last_update}"
            ).lower()
            if needle and needle not in haystack:
                continue
            rows.append(package)
        header = self._app_table.horizontalHeader()
        sort_column = header.sortIndicatorSection()
        sort_order = header.sortIndicatorOrder()
        selected = self._selected_app_package()
        self._app_table.setSortingEnabled(False)
        self._app_table.setRowCount(0)
        for package in rows:
            row = self._app_table.rowCount()
            self._app_table.insertRow(row)
            version = package.version_name or (str(package.version_code) if package.version_code else "-")
            if package.version_name and package.version_code:
                version += f" ({package.version_code})"
            type_text = "系统" if package.system else "第三方"
            install = self._app_time_text(package.install_time)
            updated = self._app_time_text(package.last_update)
            path = package.apk_path or "-"
            values = (package.package, version, type_text, install, updated, path)
            keys = (
                package.package.lower(),
                package.version_code if package.version_code is not None else -1,
                1 if package.system else 0,
                package.install_time or "",
                package.last_update or "",
                package.apk_path.lower(),
            )
            for col, (value, key) in enumerate(zip(values, keys)):
                item = SortableItem(value)
                item.setData(SORT_ROLE, key)
                item.setToolTip(value)
                if col == 3 and package.install_time:
                    item.setToolTip(package.install_time)
                elif col == 4 and package.last_update:
                    item.setToolTip(package.last_update)
                if col == 0:
                    item.setData(Qt.ItemDataRole.UserRole, package.package)
                self._app_table.setItem(row, col, item)
            if package.package == self._foreground:
                self._app_table.item(row, 2).setText(f"前台 · {type_text}")
        self._app_table.setSortingEnabled(True)
        self._app_table.sortItems(sort_column, sort_order)
        if selected:
            for row in range(self._app_table.rowCount()):
                item = self._app_table.item(row, 0)
                if item is not None and item.data(Qt.ItemDataRole.UserRole) == selected:
                    self._app_table.selectRow(row)
                    break
        self._app_count.setText(f"{len(rows)} / {len(self._packages)} 个应用")

    def _selected_app_package(self) -> str:
        row = self._app_table.currentRow()
        if row < 0:
            return ""
        item = self._app_table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else ""

    def _app_selection_changed(self) -> None:
        package = self._selected_app_package()
        self._update_buttons()
        if package:
            self._app_hint.setText(package)

    def _use_app_row_current(self) -> None:
        row = self._app_table.currentRow()
        if row >= 0:
            self._use_app_row(row)

    def _use_app_row(self, row: int) -> None:
        item = self._app_table.item(row, 0)
        if not item:
            return
        package = item.data(Qt.ItemDataRole.UserRole)
        self._package_combo.setCurrentText(package)
        self._analysis_package.setCurrentText(package)
        self._log_add("info", f"调试目标已设为 {package}", "目标")
        self._show("control")

    def _launch_app(self) -> None:
        if not self._device_online or not self._serial:
            self._log_add("warning", "请先选择在线设备。", "ADB")
            return
        package = self._selected_app_package() or self._package_value()
        if not valid_package(package):
            self._log_add("error", "请先选择一个有效包名。", "ADB")
            return
        adb = Adb(self._adb_path_ent.text().strip(), self._serial)

        def worker():
            output = adb.start_app(package)
            pid = adb.pidof(package)
            foreground = adb.foreground_package()
            self._q.put({"kind": "app_launched", "package": package, "output": output,
                         "pid": pid, "foreground": foreground})

        self._submit("launch", worker)

    def _force_stop_app(self) -> None:
        if not self._device_online or not self._serial:
            self._log_add("warning", "请先选择在线设备。", "ADB")
            return
        package = self._selected_app_package() or self._package_value()
        if not valid_package(package):
            self._log_add("error", "请先选择一个有效包名。", "ADB")
            return
        if QMessageBox.question(self, "强制停止", f"确定强制停止 {package}？") != QMessageBox.StandardButton.Yes:
            return
        adb = Adb(self._adb_path_ent.text().strip(), self._serial)

        def worker():
            adb.force_stop(package)
            self._q.put({"kind": "app_stopped", "package": package})

        self._submit("force_stop", worker)

    def _app_to_analysis(self) -> None:
        package = self._selected_app_package() or self._package_value()
        if package:
            self._analysis_package.setCurrentText(package)
            self._show("analysis")

    def _copy_package(self) -> None:
        package = self._selected_app_package() or self._package_value()
        if package:
            QApplication.clipboard().setText(package)
            self._log_add("info", f"已复制 {package}", "剪贴板")

    # ──────────────────────────────────────────────────────────────
    # Frida session
    # ──────────────────────────────────────────────────────────────

    def _package_value(self) -> str:
        if not hasattr(self, "_package_combo"):
            return ""
        return self._package_combo.currentText().strip()

    def _deploy_frida_server(self) -> None:
        if "start" in self._busy:
            self._log_add("warning", "调试会话正在启动，请稍后再部署 frida-server。", "Frida")
            return
        if not self._device_online or not self._serial:
            self._log_add("warning", "请先选择在线设备。", "ADB")
            return
        serial = self._serial
        adb = Adb(self._adb_path_ent.text().strip(), serial)
        self._log_add("info", f"正在检查并部署 frida-server 到 {serial}…", "Frida")

        def worker():
            result = deploy_frida_server(adb)
            self._q.put({"kind": "frida_server_result", "result": result})

        self._submit("frida_server", worker)

    def _on_frida_server_result(self, event: dict) -> None:
        result = event.get("result", {})
        if result.get("started"):
            self._log_add(
                "success",
                f"frida-server 已启动: {result.get('message', '')} · "
                f"{result.get('asset', '')} ({result.get('root', '')})",
                "Frida",
            )
            self._set_status("frida", None, "Frida 连接: 未连接（server 已启动）")
        else:
            self._log_add("info", f"frida-server 已在运行: {result.get('message', '')}", "Frida")
        self._refresh_device_info()

    def _install_ca_certificate(self) -> None:
        if not self._device_online or not self._serial:
            self._log_add("warning", "请先选择在线设备。", "CA")
            return
        if self._session_active:
            self._log_add("warning", "请先停止调试会话，再安装证书。", "CA")
            return
        path, _ = QFileDialog.getOpenFileName(
            self,
            "选择 CA 证书（Burp / Yakit 等）",
            "",
            "CA 证书 (*.pem *.crt *.cer *.der);;所有文件 (*)",
        )
        if not path:
            return
        self._log_add("info", f"正在解析并安装证书: {os.path.basename(path)}…", "CA")

        def worker():
            session = self._proxy_worker_session()
            if session is None:
                return
            result = session.install_ca_certificate(path)
            self._q.put({"kind": "cert_result", "path": path, "result": result})

        self._submit("cert_install", worker)

    def _on_cert_result(self, event: dict) -> None:
        result = event.get("result", {})
        certificates = result.get("certificates", [])
        names = ", ".join(
            str(item.get("name", "")) for item in certificates if item.get("name")
        )
        detail = str(result.get("detail", ""))
        store = str(result.get("store", ""))
        if result.get("installed"):
            if store == "user":
                self._log_add(
                    "warning",
                    f"证书已写入用户库: {names}。{detail}",
                    "CA",
                )
            else:
                self._log_add(
                    "success",
                    f"证书已安装到系统信任库: {names}。{detail}",
                    "CA",
                )
        else:
            self._log_add("error", f"证书安装失败: {detail}", "CA")
        if hasattr(self, "_cert_page_status"):
            if result.get("installed"):
                store_label = "用户证书库" if store == "user" else "系统信任库"
                self._cert_page_status.setText(
                    f"已安装到{store_label}：{names}。{detail}"
                )
            else:
                self._cert_page_status.setText(f"安装失败：{detail}")

    def _start_session(self) -> None:
        if self._session_active:
            self._log_add("warning", "已有会话在运行，请先停止。", "Frida")
            return
        if "frida_server" in self._busy:
            self._log_add("warning", "frida-server 正在部署，请稍后启动。", "Frida")
            return
        if not self._device_online or not self._serial:
            self._log_add("error", "请先连接在线设备。", "ADB")
            return
        package = self._package_value()
        if not valid_package(package):
            self._log_add("error", "请输入有效包名，例如 com.example.app。", "Frida")
            return
        spawn = self._mode_combo.currentIndex() == 0
        serial = self._serial
        adb_path = self._adb_path_ent.text().strip()
        self._frida.dump_dir = os.path.join(self._analysis_target_dir(package), "dex_dump")
        scripts = []
        for hook in self._hooks:
            if hook.filename in self._auto_hooks:
                try:
                    scripts.append((hook.filename, read_script(hook.path)))
                except (OSError, UnicodeError) as exc:
                    self._log_add("error", f"读取 {hook.filename} 失败: {exc}", "Hook")
        self._cfg["last_package"] = package
        self._cfg["spawn_mode"] = spawn
        self._save_cfg()
        self._log_add(
            "info",
            f"启动 {package} · {'Spawn' if spawn else 'Attach'} · 自动脚本 {len(scripts)} 个",
            "Frida",
        )

        def worker():
            adb = Adb(adb_path, serial)
            running, server_message = adb.frida_server()
            if not running:
                self._q.put({
                    "kind": "log",
                    "level": "info",
                    "msg": f"frida-server 未运行（{server_message}），正在自动部署…",
                    "tag": "Frida",
                })
                result = deploy_frida_server(adb)
                self._q.put({
                    "kind": "log",
                    "level": "success",
                    "msg": f"frida-server 已就绪: {result.get('message', '')}",
                    "tag": "Frida",
                })
            if spawn:
                adb.force_stop(package)
            info = self._frida.start(package, spawn, scripts, serial)
            self._q.put({"kind": "start_result", "info": info})

        self._submit("start", worker)

    def _on_start_result(self, event: dict) -> None:
        info = event.get("info", {})
        self._session_active = True
        self._session_info = info
        self._current_pid = info.get("pid")
        loaded = set(info.get("loaded", []))
        self._injected = loaded
        failures = info.get("failures", [])
        self._log_add(
            "success",
            f"会话已建立 · PID {info.get('pid')} · 已注入 {len(loaded)} 个脚本",
            "Frida",
        )
        for failure in failures:
            self._log_add("error", f"脚本加载失败: {failure}", "Hook")
        self._set_status("frida", True, "Frida 连接: 已连接")
        self._set_status("app", True, f"应用会话: {info.get('package', '')}")
        self._set_session_ui(True)
        self._update_hook_status_rows()
        self._update_session_detail()
        self._refresh_device_info()
        if self._stop_requested:
            self._stop_requested = False
            self._log_add("info", "会话已建立，按请求立即停止。", "Frida")
            self._stop_session()

    def _stop_session(self) -> None:
        if not self._session_active:
            if "start" in self._busy:
                self._stop_requested = True
                self._log_add("info", "已请求停止，会话建立后将立即关闭。", "Frida")
            return
        self._log_add("info", "正在停止 Frida 会话…", "Frida")

        def worker():
            self._frida.stop()
            self._q.put({"kind": "stop_result"})

        self._submit("stop", worker)
        self._set_session_ui(False)

    def _on_stop_result(self) -> None:
        self._stop_requested = False
        self._session_active = False
        self._session_info = {}
        self._injected = set()
        self._current_pid = None
        self._set_status("frida", None, "Frida 连接: 未连接")
        self._set_status("app", None, "应用会话: 未启动")
        self._session_detail.setText("")
        self._set_session_ui(False)
        self._update_hook_status_rows()
        self._log_add("info", "Frida 会话已停止", "Frida")

    def _on_session_lost(self, event: dict) -> None:
        if not self._session_active:
            return
        reason = event.get("reason", "")
        try:
            self._frida.stop()
        except Exception:
            pass
        self._session_active = False
        self._session_info = {}
        self._injected = set()
        self._current_pid = None
        self._set_status("frida", False, "Frida 连接: 已断开")
        self._set_status("app", None, "应用会话: 已断开")
        self._set_session_ui(False)
        self._update_hook_status_rows()
        self._log_add("warning", f"Frida 会话断开 {reason}".strip(), "Frida")

    def _set_session_ui(self, active: bool) -> None:
        self._btn_start.setEnabled(
            not active
            and self._device_online
            and bool(self._serial)
            and "frida_server" not in self._busy
            and "start" not in self._busy
            and "stop" not in self._busy
        )
        self._btn_stop.setEnabled((active or "start" in self._busy) and "stop" not in self._busy)
        self._device_combo.setEnabled(not active)
        self._package_combo.setEnabled(not active)
        self._mode_combo.setEnabled(not active)
        self._update_buttons()
        if not active:
            self._session_detail.setText("")

    def _set_status(self, key: str, ok, text: str) -> None:
        if key not in self._dots:
            return
        if not hasattr(self, "_status_states"):
            self._status_states = {}
        self._status_states[key] = ok
        c = THEMES[self._theme_name]
        color = c["success"] if ok else (c["text4"] if ok is None else c["error"])
        self._dots[key].set_color(color)
        self._status_rows[key].setText(text)
        if key == "app":
            self._sb_status.setText("● 调试中" if ok else "● 空闲")
            self._sb_status.setStyleSheet(f"color:{color};")

    def _update_session_detail(self) -> None:
        if not hasattr(self, "_session_detail"):
            return
        parts = []
        if self._session_active:
            parts.append(f"PID {self._current_pid}")
            parts.append(self._session_info.get("mode", ""))
            parts.append(f"脚本 {len(self._injected)}")
        if self._foreground:
            parts.append(f"前台 {self._foreground}")
        frida_msg = getattr(self, "_frida_server_label", "")
        if frida_msg:
            parts.append(frida_msg)
        self._session_detail.setText(" · ".join(part for part in parts if part))

    def _update_buttons(self) -> None:
        if not hasattr(self, "_btn_start"):
            return
        active = self._session_active
        busy = self._busy
        online = self._device_online and bool(self._serial)
        server_busy = "frida_server" in busy
        if hasattr(self, "_btn_adb_connect"):
            self._btn_adb_connect.setEnabled("auto_connect" not in busy)
        self._btn_start.setEnabled(
            not active
            and online
            and not server_busy
            and "start" not in busy
            and "stop" not in busy
        )
        self._btn_stop.setEnabled((active or "start" in busy) and "stop" not in busy)
        if hasattr(self, "_btn_frida_server"):
            self._btn_frida_server.setEnabled(
                online and not active and not server_busy and "start" not in busy
            )
        cert_busy = "cert_install" in busy
        proxy_busy = "proxy_start" in busy or "proxy_stop" in busy
        cert_enabled = (
            online
            and not active
            and not cert_busy
            and not proxy_busy
            and "start" not in busy
            and not server_busy
        )
        for name in ("_btn_install_cert", "_btn_install_cert_page"):
            button = getattr(self, name, None)
            if button:
                button.setEnabled(cert_enabled)
                button.setText(
                    "安装中…"
                    if cert_busy
                    else ("选择证书并安装" if name == "_btn_install_cert_page" else "安装证书")
                )
        ca_busy = "proxy_ca_install" in busy or "proxy_ca_export" in busy
        if hasattr(self, "_btn_proxy_ca_install"):
            self._btn_proxy_ca_install.setEnabled(
                online
                and not active
                and not proxy_busy
                and not ca_busy
                and "start" not in busy
                and not server_busy
            )
            self._btn_proxy_ca_install.setText(
                "安装中…" if "proxy_ca_install" in busy else "生成并安装 CA"
            )
        if hasattr(self, "_btn_proxy_ca_export"):
            self._btn_proxy_ca_export.setEnabled(not ca_busy)
            self._btn_proxy_ca_export.setText(
                "导出中…" if "proxy_ca_export" in busy else "导出 CA"
            )
        if hasattr(self, "_proxy_bypass"):
            self._proxy_bypass.setEnabled(not active and "proxy_start" not in busy)
        self._sync_proxy_button()
        if hasattr(self, "_upstream_proxy_enabled"):
            upstream_editable = not active and not proxy_busy
            self._upstream_proxy_enabled.setEnabled(upstream_editable)
            self._sync_upstream_proxy_state()
        if hasattr(self, "_cert_page_status"):
            if not online:
                self._cert_page_status.setText("请先在控制台连接在线设备。")
            elif cert_busy:
                self._cert_page_status.setText("正在推送并安装证书…")
            elif active:
                self._cert_page_status.setText("调试会话运行中，停止会话后才能安装证书。")
            elif source_text(self._cert_page_status).startswith(("请先", "正在推送", "调试会话")):
                self._cert_page_status.setText("设备在线，可以选择证书安装。")
        apps_busy = "apps" in busy
        for name in ("_btn_load_packages", "_btn_refresh_apps"):
            button = getattr(self, name, None)
            if button:
                button.setEnabled(online and not apps_busy)
        if hasattr(self, "_btn_load_packages"):
            self._btn_load_packages.setText("加载中…" if apps_busy else "从设备加载")
        if hasattr(self, "_btn_refresh_apps"):
            self._btn_refresh_apps.setText("刷新中…" if apps_busy else "刷新列表")
        if hasattr(self, "_app_table"):
            has_selection = bool(self._selected_app_package())
            for name in ("_btn_app_launch", "_btn_app_stop"):
                button = getattr(self, name, None)
                if button:
                    button.setEnabled(online and has_selection)
        if hasattr(self, "_app_system_cb"):
            self._app_system_cb.setEnabled(online and not apps_busy)
        if hasattr(self, "_btn_analyze"):
            analysis_busy = "analysis" in busy
            self._btn_analyze.setEnabled(not analysis_busy and online)
            self._btn_cancel_analysis.setEnabled(analysis_busy)
            if hasattr(self, "_btn_save_source"):
                self._btn_save_source.setEnabled(
                    bool(self._analysis_source_dir())
                    and not analysis_busy
                    and "save_source" not in busy
                )
        if hasattr(self, "_btn_logcat_start"):
            running = self._logcat_thread is not None and self._logcat_thread.is_alive()
            self._btn_logcat_start.setEnabled(online and not running)
            self._btn_logcat_stop.setEnabled(running)

    # ──────────────────────────────────────────────────────────────
    # Hook actions
    # ──────────────────────────────────────────────────────────────

    def _refresh_hooks(self) -> None:
        self._hooks = discover_hooks(HOOK_DIR)
        self._render_hooks()
        self._update_auto_hint()
        self._refresh_editor_files()

    def _render_hooks(self) -> None:
        if not hasattr(self, "_hook_table"):
            return
        self._rebuilding_hooks = True
        self._hook_table.setRowCount(0)
        self._hook_rows = {}
        for hook in self._hooks:
            row = self._hook_table.rowCount()
            self._hook_table.insertRow(row)
            auto_item = QTableWidgetItem()
            auto_item.setFlags(
                Qt.ItemFlag.ItemIsUserCheckable
                | Qt.ItemFlag.ItemIsEnabled
                | Qt.ItemFlag.ItemIsSelectable
            )
            auto_item.setCheckState(
                Qt.CheckState.Checked if hook.filename in self._auto_hooks else Qt.CheckState.Unchecked
            )
            auto_item.setData(Qt.ItemDataRole.UserRole, hook.filename)
            auto_item.setToolTip("点击“自动”列任意位置切换；空格键也可切换")
            self._hook_table.setItem(row, 0, auto_item)
            name_item = QTableWidgetItem(hook.filename)
            name_item.setData(Qt.ItemDataRole.UserRole, hook.filename)
            self._hook_table.setItem(row, 1, name_item)
            self._hook_table.setItem(row, 2, QTableWidgetItem(hook.category))
            desc_item = QTableWidgetItem(hook.description)
            desc_item.setToolTip(hook.description)
            self._hook_table.setItem(row, 3, desc_item)
            status = "已注入" if hook.filename in self._injected else ("等待注入" if self._session_active else "未注入")
            status_item = QTableWidgetItem(status)
            self._hook_table.setItem(row, 4, status_item)
            if hook.filename in self._injected:
                status_item.setForeground(QBrush(QColor(THEMES[self._theme_name]["success"])))
            self._hook_rows[hook.filename] = (auto_item, status_item)
        self._hook_summary.setText(f"{len(self._hooks)} 个脚本 · 自动 {len(self._auto_hooks)} 个")
        self._rebuilding_hooks = False

    def eventFilter(self, watched, event) -> bool:
        table = getattr(self, "_hook_table", None)
        if table is not None and watched is table.viewport():
            etype = event.type()
            if etype == QEvent.Type.MouseButtonPress:
                if event.button() == Qt.MouseButton.LeftButton:
                    index = table.indexAt(event.position().toPoint())
                    if index.isValid() and index.column() == 0:
                        item = table.item(index.row(), 0)
                        if item is not None:
                            self._toggle_hook_auto(item)
                        return True
            elif etype in (QEvent.Type.MouseButtonRelease, QEvent.Type.MouseButtonDblClick):
                index = table.indexAt(event.position().toPoint())
                if index.isValid() and index.column() == 0:
                    return True
        return super().eventFilter(watched, event)

    def _toggle_hook_auto(self, item: QTableWidgetItem) -> None:
        checked = item.checkState() == Qt.CheckState.Checked
        item.setCheckState(Qt.CheckState.Unchecked if checked else Qt.CheckState.Checked)

    def _hook_item_changed(self, item: QTableWidgetItem) -> None:
        if self._rebuilding_hooks or item.column() != 0:
            return
        name = item.data(Qt.ItemDataRole.UserRole)
        if not name:
            return
        if item.checkState() == Qt.CheckState.Checked:
            self._auto_hooks.add(name)
        else:
            self._auto_hooks.discard(name)
        self._save_cfg()
        self._update_auto_hint()
        self._hook_summary.setText(f"{len(self._hooks)} 个脚本 · 自动 {len(self._auto_hooks)} 个")

    def _select_all_hooks(self, _checked: bool = False) -> None:
        self._set_all_auto(True)

    def _select_none_hooks(self, _checked: bool = False) -> None:
        self._set_all_auto(False)

    def _set_all_auto(self, checked: bool) -> None:
        if not hasattr(self, "_hook_table") or not self._hooks:
            return
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        self._hook_table.blockSignals(True)
        try:
            for hook in self._hooks:
                row = self._hook_rows.get(hook.filename)
                if row is not None:
                    row[0].setCheckState(state)
        finally:
            self._hook_table.blockSignals(False)
        self._auto_hooks = {hook.filename for hook in self._hooks} if checked else set()
        self._save_cfg()
        self._update_auto_hint()
        self._hook_summary.setText(f"{len(self._hooks)} 个脚本 · 自动 {len(self._auto_hooks)} 个")

    def _update_auto_hint(self) -> None:
        if hasattr(self, "_auto_hint"):
            self._auto_hint.setText(f"自动注入: {len(self._auto_hooks)} 个脚本")

    def _selected_hook(self) -> str:
        row = self._hook_table.currentRow()
        if row < 0:
            return ""
        item = self._hook_table.item(row, 1)
        return item.data(Qt.ItemDataRole.UserRole) if item else ""

    def _open_hook_picker(self) -> None:
        self._show("hook")
        preferred = (
            "emulator_abi.js",
            "anti_emulator.js",
            "universal_ssl_bypass.js",
        )
        for name in preferred:
            if self._select_hook_row(name):
                return
        self._log_add("warning", "Hook 脚本列表为空，请先刷新或添加脚本。", "Hook")

    def _select_hook_row(self, name: str) -> bool:
        if not hasattr(self, "_hook_table") or not name:
            return False
        for row in range(self._hook_table.rowCount()):
            item = self._hook_table.item(row, 1)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == name:
                self._hook_table.selectRow(row)
                self._hook_table.scrollToItem(
                    item, QAbstractItemView.ScrollHint.PositionAtCenter
                )
                self._hook_table.setFocus()
                self._log_add("info", f"已定位 Hook 脚本: {name}", "Hook")
                return True
        return False

    def _find_hook(self, name: str):
        for hook in self._hooks:
            if hook.filename == name:
                return hook
        return None

    def _inject_selected(self) -> None:
        name = self._selected_hook()
        if not name:
            self._log_add("warning", "请先在表格中选择脚本。", "Hook")
            return
        self._inject_hook(name)

    def _inject_all(self) -> None:
        for hook in self._hooks:
            if hook.filename not in self._injected:
                self._inject_hook(hook.filename)

    def _inject_hook(self, name: str) -> None:
        if not self._session_active:
            self._log_add("error", "请先启动 Frida 会话，再注入脚本。", "Hook")
            return
        hook = self._find_hook(name)
        if not hook:
            return
        try:
            source = read_script(hook.path)
        except (OSError, UnicodeError) as exc:
            self._log_add("error", f"读取 {name} 失败: {exc}", "Hook")
            return

        def worker():
            self._frida.load_script(name, source)

        self._submit(f"hook:{name}", worker)

    def _unload_selected(self) -> None:
        name = self._selected_hook()
        if not name:
            self._log_add("warning", "请先选择脚本。", "Hook")
            return
        if not self._session_active:
            self._log_add("error", "没有活动会话。", "Hook")
            return

        def worker():
            self._frida.unload_script(name)

        self._submit(f"unhook:{name}", worker)

    def _on_script_loaded(self, event: dict) -> None:
        name = event.get("script", "")
        if not name:
            return
        self._injected.add(name)
        self._update_hook_status_rows()
        self._update_session_detail()
        self._log_add("success", f"脚本已注入: {name}", "Hook")

    def _on_script_unloaded(self, event: dict) -> None:
        name = event.get("script", "")
        self._injected.discard(name)
        self._update_hook_status_rows()
        self._update_session_detail()
        if name:
            self._log_add("info", f"脚本已卸载: {name}", "Hook")

    def _update_hook_status_rows(self) -> None:
        c = THEMES[self._theme_name]
        for name, (auto_item, status_item) in self._hook_rows.items():
            if name in self._injected:
                status_item.setText("已注入")
                status_item.setForeground(QBrush(QColor(c["success"])))
            elif self._session_active:
                status_item.setText("等待注入")
                status_item.setForeground(QBrush(QColor(c["text3"])))
            else:
                status_item.setText("未注入")
                status_item.setForeground(QBrush(QColor(c["text3"])))

    def _edit_selected_hook(self) -> None:
        row = self._hook_table.currentRow()
        if row < 0:
            return
        item = self._hook_table.item(row, 1)
        if item:
            self._open_in_editor(item.data(Qt.ItemDataRole.UserRole))

    def _edit_hook_row(self, item: QTableWidgetItem) -> None:
        row_item = self._hook_table.item(item.row(), 1)
        if row_item:
            self._open_in_editor(row_item.data(Qt.ItemDataRole.UserRole))

    # ──────────────────────────────────────────────────────────────
    # Editor actions
    # ──────────────────────────────────────────────────────────────

    def _refresh_editor_files(self) -> None:
        if not hasattr(self, "_editor_combo"):
            return
        current = self._editor_path
        self._editor_combo.blockSignals(True)
        self._editor_combo.clear()
        for hook in discover_hooks(HOOK_DIR):
            self._editor_combo.addItem(hook.filename, hook.path)
        self._editor_combo.blockSignals(False)
        if current:
            index = self._editor_combo.findData(current)
            if index >= 0:
                self._editor_combo.setCurrentIndex(index)

    def _editor_changed(self, index: int) -> None:
        if not hasattr(self, "_editor"):
            return
        if self._editor_dirty:
            answer = QMessageBox.question(
                self,
                "未保存的修改",
                "当前脚本有未保存的修改，切换会丢失。是否继续？",
            )
            if answer != QMessageBox.StandardButton.Yes:
                old_index = self._editor_combo.findData(self._editor_path)
                if old_index >= 0:
                    self._editor_combo.blockSignals(True)
                    self._editor_combo.setCurrentIndex(old_index)
                    self._editor_combo.blockSignals(False)
                return
        path = self._editor_combo.itemData(index)
        if path:
            self._load_editor_file(path)

    def _load_editor_file(self, path: str) -> None:
        if not path or not os.path.exists(path):
            return
        try:
            source = read_script(path)
        except (OSError, UnicodeError) as exc:
            self._log_add("error", f"读取脚本失败: {exc}", "编辑器")
            return
        self._editor_path = path
        self._editor.blockSignals(True)
        self._editor.setPlainText(source)
        self._editor.blockSignals(False)
        self._editor_dirty = False
        self._editor_state.setText("")
        self._editor_hint.setText(path)
        index = self._editor_combo.findData(path)
        if index >= 0 and index != self._editor_combo.currentIndex():
            self._editor_combo.blockSignals(True)
            self._editor_combo.setCurrentIndex(index)
            self._editor_combo.blockSignals(False)

    def _open_in_editor(self, name: str) -> None:
        hook = self._find_hook(name)
        if not hook:
            return
        self._show("editor")
        self._load_editor_file(hook.path)

    def _editor_text_changed(self) -> None:
        if not self._editor_path and not self._editor.toPlainText().strip():
            return
        self._editor_dirty = True
        self._editor_state.setText("● 未保存")
        self._editor_state.setStyleSheet(f"color:{THEMES[self._theme_name]['warning']};")

    def _editor_new(self) -> None:
        name, ok = QInputDialog.getText(self, "新建脚本", "文件名（.js）:", text="custom_hook.js")
        if not ok or not name.strip():
            return
        name = name.strip()
        if not name.endswith(".js"):
            name += ".js"
        path = os.path.join(HOOK_DIR, os.path.basename(name))
        if os.path.exists(path):
            QMessageBox.warning(self, "已存在", f"{name} 已存在。")
            return
        template = (
            "/**\n"
            " * Badger custom script\n"
            " * Loaded by Frida; use send() to report structured events.\n"
            " */\n"
            "Java.perform(function () {\n"
            "    send({ type: 'log', level: 'info', tag: 'Custom', msg: 'script loaded' });\n"
            "});\n"
        )
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(template)
        except (OSError, UnicodeError) as exc:
            self._log_add("error", f"创建失败: {exc}", "编辑器")
            return
        self._refresh_hooks()
        self._load_editor_file(path)
        self._log_add("success", f"已创建 {name}", "编辑器")

    def _editor_save(self) -> bool:
        if not self._editor_path:
            return self._editor_save_as()
        try:
            with open(self._editor_path, "w", encoding="utf-8") as handle:
                handle.write(self._editor.toPlainText())
        except (OSError, UnicodeError) as exc:
            self._log_add("error", f"保存失败: {exc}", "编辑器")
            return False
        self._editor_dirty = False
        self._editor_state.setText("已保存")
        self._editor_state.setStyleSheet(f"color:{THEMES[self._theme_name]['success']};")
        self._log_add("success", f"已保存 {os.path.basename(self._editor_path)}", "编辑器")
        self._refresh_hooks()
        return True

    def _editor_save_as(self) -> bool:
        path, _ = QFileDialog.getSaveFileName(
            self, "另存为 Frida 脚本", os.path.join(HOOK_DIR, "custom_hook.js"), "JavaScript (*.js)"
        )
        if not path:
            return False
        if not path.lower().endswith(".js"):
            path += ".js"
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(self._editor.toPlainText())
        except (OSError, UnicodeError) as exc:
            self._log_add("error", f"保存失败: {exc}", "编辑器")
            return False
        self._editor_path = path
        self._editor_dirty = False
        self._editor_state.setText("已保存")
        self._editor_state.setStyleSheet(f"color:{THEMES[self._theme_name]['success']};")
        self._editor_hint.setText(path)
        self._refresh_hooks()
        self._refresh_editor_files()
        self._log_add("success", f"已另存为 {os.path.basename(path)}", "编辑器")
        return True

    def _editor_run(self) -> None:
        if not self._session_active:
            self._log_add("error", "请先在控制台启动 Frida 会话。", "编辑器")
            return
        if self._editor_dirty or not self._editor_path:
            if not self._editor_save():
                return
        source = self._editor.toPlainText()
        name = os.path.basename(self._editor_path)
        if not source.strip():
            self._log_add("warning", "脚本为空。", "编辑器")
            return

        def worker():
            self._frida.load_script(name, source)

        self._submit(f"editor:{name}", worker)
        self._log_add("info", f"正在运行 {name}", "编辑器")

    # ──────────────────────────────────────────────────────────────
    # Capture actions
    # ──────────────────────────────────────────────────────────────

    def _on_http(self, event: dict) -> None:
        record = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "method": str(event.get("method", "GET")),
            "url": str(event.get("url", "")),
            "status": event.get("status", ""),
            "ms": event.get("ms", 0),
            "source": str(event.get("source", "okhttp")),
            "req_version": str(event.get("req_version", "HTTP/1.1")),
            "req_target": str(event.get("req_target", "")),
            "req_headers": str(event.get("req_headers", "")),
            "req_body": str(event.get("req_body", "")),
            "resp_version": str(event.get("resp_version", "HTTP/1.1")),
            "resp_reason": str(event.get("resp_reason", "")),
            "resp_headers": str(event.get("resp_headers", "")),
            "resp_body": str(event.get("resp_body", "")),
            "error": str(event.get("error", "")),
        }
        self._captures.insert(0, record)
        if len(self._captures) > 2000:
            self._captures.pop()
            if self._capture_table.rowCount() > 2000:
                self._capture_table.removeRow(self._capture_table.rowCount() - 1)
        needle = self._capture_filter.text().strip().lower()
        haystack = f"{record['method']} {record['url']} {record['source']}".lower()
        if not needle or needle in haystack:
            self._capture_table.insertRow(0)
            self._fill_capture_row(0, record)
        self._capture_count.setText(f"{len(self._captures)} 条")

    def _fill_capture_row(self, row: int, record: dict) -> None:
        status = str(record.get("status", ""))
        if record.get("error") and (not status or status == "0"):
            status = "ERR"
        values = [
            record["time"], record["method"], record["url"], status,
            f"{record['ms']} ms" if record.get("ms") else "-", record["source"],
        ]
        for col, value in enumerate(values):
            item = QTableWidgetItem(value)
            item.setToolTip(value if col != 3 else (record.get("error") or value))
            if col == 0:
                item.setData(Qt.ItemDataRole.UserRole, record)
            self._capture_table.setItem(row, col, item)
        status_item = self._capture_table.item(row, 3)
        if status_item:
            if status == "ERR":
                status_item.setForeground(QBrush(QColor("#f87171")))
                return
            try:
                code = int(status)
            except (TypeError, ValueError):
                code = 0
            color = "#4ade80" if 200 <= code < 300 else ("#fbbf24" if 300 <= code < 400 else "#f87171")
            if code:
                status_item.setForeground(QBrush(QColor(color)))

    def _render_captures(self) -> None:
        if not hasattr(self, "_capture_table"):
            return
        needle = self._capture_filter.text().strip().lower()
        self._capture_table.setRowCount(0)
        for record in self._captures:
            haystack = f"{record['method']} {record['url']} {record['source']}".lower()
            if needle and needle not in haystack:
                continue
            row = self._capture_table.rowCount()
            self._capture_table.insertRow(row)
            self._fill_capture_row(row, record)
        self._capture_count.setText(f"{len(self._captures)} 条")

    def _current_capture(self) -> dict | None:
        row = self._capture_table.currentRow()
        if row < 0:
            return None
        item = self._capture_table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _capture_selection_changed(self) -> None:
        record = self._current_capture()
        if not record:
            self._capture_detail.clear()
            return
        text = self._format_capture(record)
        summary = self._capture_crypto_summary(record)
        if summary:
            text += "\n\n── 自动分析（本地，不上传） ──\n" + summary
        self._capture_detail.setPlainText(text)

    @staticmethod
    def _record_content_type(record: dict, response: bool) -> str:
        headers = str(record.get("resp_headers" if response else "req_headers") or "")
        for line in headers.splitlines():
            if line.lower().startswith("content-type:"):
                return line.split(":", 1)[1].strip()
        return ""

    def _capture_crypto_summary(self, record: dict) -> str:
        cache_key = id(record)
        cached = self._crypto_cache.get(cache_key)
        if cached is not None:
            return cached
        parts: list[str] = []
        for label, response in (("请求体", False), ("响应体", True)):
            body = str(record.get("resp_body" if response else "req_body") or "")
            if not body.strip():
                continue
            result = analyze_payload(body, self._record_content_type(record, response))
            suspected = [item for item in result.get("fields", []) if item.get("suspected")]
            detections = result.get("detections") or []
            if not suspected and not detections and not result.get("jwt"):
                continue
            line = f"{label}: {result.get('summary', '')}"
            for item in suspected[:3]:
                detail = f"{item['path']} · {item.get('encoding') or '高熵'}"
                if item.get("decoded_length"):
                    detail += f" → {item['decoded_length']} 字节"
                line += f"\n  - {detail}"
            if result.get("jwt"):
                line += f"\n  - JWT alg={result['jwt'].get('alg') or '?'}"
            parts.append(line)
        summary = "\n".join(parts)
        if len(self._crypto_cache) > 400:
            self._crypto_cache.clear()
        self._crypto_cache[cache_key] = summary
        return summary

    def _on_crypto_event(self, event: dict) -> None:
        self._crypto_events.append(event)
        if len(self._crypto_events) > 500:
            self._crypto_events = self._crypto_events[-500:]
        op = str(event.get("op", "crypto"))
        algorithm = str(event.get("algorithm", ""))
        key_hex = str(event.get("key_hex", ""))
        iv_hex = str(event.get("iv_hex", ""))
        key_len = len(key_hex) // 2
        detail = f"{op} {algorithm}".strip()
        if key_len:
            detail += f" · key {key_len}B {key_hex[:32]}"
        if iv_hex:
            detail += f" · iv {len(iv_hex) // 2}B {iv_hex[:24]}"
        self._log_add("info", detail, "Crypto")

    def _open_crypto_dialog(self) -> None:
        record = self._current_capture()
        if not record:
            self._log_add("warning", "请先在表格中选择一条请求。", "Crypto")
            return
        dialog = CryptoDialog(self, record, self._crypto_events)
        dialog.exec()

    @staticmethod
    def _capture_request_target(record: dict) -> str:
        target = str(record.get("req_target") or "").strip()
        if target.lower().startswith(("http://", "https://")):
            parsed = urlsplit(target)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            return path
        if target:
            return target
        parsed = urlsplit(str(record.get("url", "")))
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        return path

    @staticmethod
    def _raw_http_packet(record: dict, response: bool = False) -> str:
        """Build a Burp-style raw message: start line, headers, blank line, body."""
        if response:
            try:
                status = int(record.get("status", 0) or 0)
            except (TypeError, ValueError):
                status = 0
            if status <= 0:
                return ""
            version = str(record.get("resp_version") or "HTTP/1.1")
            reason = str(record.get("resp_reason") or HTTP_REASONS.get(status, ""))
            start = f"{version} {status} {reason}".rstrip()
            headers = record.get("resp_headers", "")
            body = record.get("resp_body", "")
        else:
            version = str(record.get("req_version") or "HTTP/1.1")
            start = f"{record.get('method', 'GET')} {App._capture_request_target(record)} {version}"
            headers = record.get("req_headers", "")
            body = record.get("req_body", "")

        header_text = str(headers or "").replace("\r\n", "\n").strip("\n")
        header_lines = [line for line in header_text.split("\n") if line.strip()] if header_text else []
        if not response:
            header_lines = [
                line
                for line in header_lines
                if not line.lower().startswith(("proxy-connection:", "proxy-authorization:"))
            ]
            if not any(line.lower().startswith("host:") for line in header_lines):
                host = urlsplit(str(record.get("url", ""))).netloc
                if host:
                    header_lines.insert(0, f"Host: {host}")

        lines = [start, *header_lines, ""]
        if body:
            lines.append(str(body))
        return "\n".join(lines)

    @staticmethod
    def _format_capture(record: dict) -> str:
        request_packet = App._raw_http_packet(record)
        response_packet = App._raw_http_packet(record, response=True)
        parts = [
            "── 概要 ──",
            f"{record.get('method', '')} {record.get('url', '')}",
            f"状态: {record.get('status', '')}    耗时: {record.get('ms', 0)} ms    来源: {record.get('source', '')}",
            "包视图: Burp 风格重建；Body 可能已解压或截断",
        ]
        if record.get("error"):
            parts += ["", "── 错误 ──", str(record.get("error"))]
        parts += [
            "",
            "── 请求包（Burp 风格） ──",
            request_packet or "(空)",
            "",
            "── 响应包（Burp 风格） ──",
            response_packet or "(未收到响应)",
            "",
            "── 字段详情 ──",
            "请求头:",
            str(record.get("req_headers", "")).replace("\r\n", "\n") or "(空)",
            "",
            "请求正文 / 请求体:",
            record.get("req_body", "") or "(空)",
            "",
            "响应头:",
            str(record.get("resp_headers", "")).replace("\r\n", "\n") or "(空)",
            "",
            "响应正文 / 响应体:",
            record.get("resp_body", "") or "(空)",
        ]
        return "\n".join(parts)

    @staticmethod
    def _shell_quote(value: str) -> str:
        return "'" + str(value).replace("'", "'\\''") + "'"

    def _copy_curl(self) -> None:
        record = self._current_capture()
        if not record:
            self._log_add("warning", "请先选择一条请求。", "API")
            return
        lines = [f"curl -X {record['method']} {self._shell_quote(record['url'])}"]
        for line in record.get("req_headers", "").splitlines():
            if ":" in line:
                name, value = line.split(":", 1)
                if name.strip().lower() in ("content-length", "host"):
                    continue
                lines.append(f"  -H {self._shell_quote(name.strip() + ': ' + value.strip())}")
        body = record.get("req_body", "")
        if body:
            lines.append(f"  --data-raw {self._shell_quote(body)}")
        QApplication.clipboard().setText(" \\\n".join(lines))
        self._log_add("success", "cURL 已复制到剪贴板", "API")

    def _copy_capture_detail(self) -> None:
        text = self._capture_detail.toPlainText()
        if text:
            QApplication.clipboard().setText(text)
            self._log_add("info", "请求详情已复制", "API")

    def _export_captures(self) -> None:
        if not self._captures:
            self._log_add("warning", "没有可导出的请求。", "API")
            return
        default = os.path.join(
            ANALYSIS_DIR, "captures_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".json"
        )
        path, _ = QFileDialog.getSaveFileName(self, "导出 API 捕获", default, "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(self._captures, handle, ensure_ascii=False, indent=2)
            self._log_add("success", f"已导出 {len(self._captures)} 条请求: {path}", "API")
        except (OSError, UnicodeError) as exc:
            self._log_add("error", f"导出失败: {exc}", "API")

    def _clear_captures(self) -> None:
        self._captures = []
        self._crypto_cache.clear()
        self._capture_table.setRowCount(0)
        self._capture_detail.clear()
        self._capture_count.setText("0 条")
        if self._api_session is not None:
            self._api_session.capture.clear()

    def _api_session_for(self, require_device: bool = True) -> AutomationSession:
        serial = self._serial or self._adb.serial
        if require_device and not serial:
            self._log_add("warning", "请先选择在线设备。", "API")
            raise AutomationError("没有在线设备")
        if self._api_session is None:
            self._api_session = AutomationSession(
                adb_path=self._adb.adb_path,
                serial=serial,
                analysis_dir=ANALYSIS_DIR,
                on_event=self._q.put,
            )
        elif serial and self._api_session.serial != serial:
            self._api_session.set_serial(serial)
        return self._api_session

    def _proxy_worker_session(self) -> AutomationSession | None:
        try:
            return self._api_session_for(require_device=True)
        except AutomationError:
            return None

    def _proxy_ca_install(self) -> None:
        if not self._device_online or not self._serial:
            self._log_add("warning", "请先选择在线设备。", "CA")
            return

        def job() -> None:
            session = self._api_session_for(require_device=True)
            result = session.proxy_install_ca()
            self._q.put({"kind": "proxy_ca_result", "scope": "install", "result": result})

        self._submit("proxy_ca_install", job)

    def _proxy_ca_export(self) -> None:
        default = os.path.join(ANALYSIS_DIR, "badger-ca.cer")
        path, _ = QFileDialog.getSaveFileName(
            self,
            "导出 Badger 代理 CA",
            default,
            "CA 证书 (*.cer *.pem *.crt);;所有文件 (*)",
        )
        if not path:
            return

        def job() -> None:
            session = self._api_session_for(require_device=False)
            result = session.proxy_export_ca(path)
            self._q.put({"kind": "proxy_ca_result", "scope": "export", "result": result})

        self._submit("proxy_ca_export", job)

    def _set_proxy_ca_state(self, ca: dict) -> None:
        if not hasattr(self, "_proxy_ca_state"):
            return
        if ca.get("trusted"):
            text = "CA: 系统信任库"
        elif ca.get("installed"):
            text = "CA: 仅用户库"
        elif ca.get("detail"):
            text = "CA: 未安装"
        else:
            text = "CA: 未生成"
        self._proxy_ca_state.setText(text)

    def _on_proxy_ca_result(self, event: dict) -> None:
        result = event.get("result", {})
        scope = event.get("scope", "")
        if scope == "export":
            if result.get("path"):
                self._log_add(
                    "success",
                    f"代理 CA 已导出（{result.get('format', '')}）: {result.get('path')}",
                    "CA",
                )
            else:
                self._log_add("error", "代理 CA 导出失败。", "CA")
            return
        installed = bool(result.get("installed"))
        trusted = bool(result.get("trusted"))
        detail = str(result.get("detail", ""))
        if trusted:
            self._log_add("success", f"Badger CA 已安装到系统信任库。{detail}", "CA")
        elif installed:
            self._log_add(
                "warning",
                f"Badger CA 仅写入用户库，targetSdk>=24 应用可能不信任。{detail}",
                "CA",
            )
        else:
            self._log_add("error", f"Badger CA 安装失败: {detail}", "CA")
        self._set_proxy_ca_state(result)

    def _sync_upstream_proxy_state(self) -> None:
        if not hasattr(self, "_upstream_proxy_enabled"):
            return
        enabled = self._upstream_proxy_enabled.isChecked() and self._upstream_proxy_enabled.isEnabled()
        self._upstream_proxy_host.setEnabled(enabled)
        self._upstream_proxy_port.setEnabled(enabled)

    def _upstream_proxy_toggled(self, checked: bool) -> None:
        self._cfg["upstream_proxy_enabled"] = bool(checked)
        self._save_cfg()
        self._sync_upstream_proxy_state()

    def _toggle_proxy(self) -> None:
        if self._proxy_running:
            self._proxy_stop()
        else:
            self._proxy_start()

    def _sync_proxy_button(self) -> None:
        button = getattr(self, "_btn_proxy_toggle", None)
        if button is None:
            return
        if "proxy_start" in self._busy:
            text, cls, enabled = "启动中…", "primary", False
            tip = "正在启动代理…"
        elif "proxy_stop" in self._busy:
            text, cls, enabled = "停止中…", "danger", False
            tip = "正在停止代理并清理设备代理…"
        elif self._proxy_running:
            text, cls, enabled = "停止代理", "danger", True
            tip = "停止代理，清除设备全局代理与 adb reverse"
        else:
            text, cls, enabled = "开始代理", "primary", True
            tip = "启动本地 MITM 代理并设置设备全局代理"
        if source_text(button) != text:
            button.setText(text)
        if button.property("class") != cls:
            button.setProperty("class", cls)
            # Dynamic properties are not re-evaluated until the style is
            # repolished; without this the button keeps its old color.
            button.style().unpolish(button)
            button.style().polish(button)
        button.setEnabled(enabled)
        button.setToolTip(tip)

    def _proxy_start(self) -> None:
        try:
            port = int(self._proxy_port.text().strip() or "8899")
        except ValueError:
            self._log_add("error", "代理端口必须是数字。", "API")
            return
        if not 1 <= port <= 65535:
            self._log_add("error", "代理端口必须在 1-65535 之间。", "API")
            return

        upstream_host = self._upstream_proxy_host.text().strip() if hasattr(self, "_upstream_proxy_host") else ""
        upstream_enabled = bool(
            hasattr(self, "_upstream_proxy_enabled") and self._upstream_proxy_enabled.isChecked()
        )
        upstream_proxy = None
        if upstream_enabled:
            try:
                upstream_port = int(self._upstream_proxy_port.text().strip() or "8080")
            except ValueError:
                self._log_add("error", "二级代理端口必须是数字。", "API")
                return
            if not 1 <= upstream_port <= 65535:
                self._log_add("error", "二级代理端口必须在 1-65535 之间。", "API")
                return
            if not upstream_host:
                self._log_add("error", "二级代理地址不能为空。", "API")
                return
            if "://" in upstream_host:
                self._log_add("error", "二级代理地址只填主机名或 IP，不要带 http://。", "API")
                return
            if upstream_host.lower() in {"127.0.0.1", "localhost", "::1", "[::1]"} and upstream_port == port:
                self._log_add("error", "二级代理不能指向 Badger 自身的代理端口。", "API")
                return
            upstream_proxy = (upstream_host, upstream_port)
        self._cfg["proxy_port"] = port
        self._cfg["upstream_proxy_enabled"] = upstream_enabled
        self._cfg["upstream_proxy_host"] = upstream_host or "127.0.0.1"
        if upstream_enabled:
            self._cfg["upstream_proxy_port"] = upstream_port
        self._save_cfg()
        package = self._package_value()
        bypass = self._proxy_bypass.isChecked() if hasattr(self, "_proxy_bypass") else False
        if bypass and not valid_package(package):
            self._log_add("warning", "启用 SSL 绕过前请先在控制台选择有效包名。", "API")
            bypass = False
        mode = "spawn" if self._mode_combo.currentIndex() == 0 else "attach"

        def job() -> None:
            session = self._proxy_worker_session()
            if session is None:
                self._q.put({
                    "kind": "error",
                    "scope": "proxy_start",
                    "message": "请先连接在线设备再启动代理。",
                })
                return
            result = session.proxy_start(
                port=port,
                package=package if bypass else "",
                mode=mode,
                install_ca=True,
                set_proxy=True,
                bypass_ssl=bypass,
                upstream_proxy=upstream_proxy,
            )
            self._q.put({"kind": "proxy_result", "scope": "proxy_start", "result": result})

        self._proxy_state.setText("代理: 启动中…")
        self._submit("proxy_start", job)

    def _proxy_stop(self) -> None:
        session = self._api_session
        if session is None:
            self._proxy_running = False
            self._sync_proxy_button()
            self._log_add("warning", "代理未运行。", "API")
            return

        def job() -> None:
            result = session.proxy_stop()
            self._q.put({"kind": "proxy_result", "scope": "proxy_stop", "result": result})

        self._proxy_state.setText("代理: 停止中…")
        self._submit("proxy_stop", job)

    def _show_server_audit(self) -> None:
        session = self._api_session
        if session is None:
            self._log_add("warning", "先启动代理并抓包，再汇总服务端接口。", "API")
            return
        dialog = ApiAuditDialog(self, session, self._package_value())
        dialog.exec()

    def _export_proxy_har(self) -> None:
        session = self._api_session
        if session is None or session.proxy is None or not session.proxy.records():
            self._log_add("warning", "没有可导出的代理请求。", "API")
            return
        default = os.path.join(
            ANALYSIS_DIR, "captures_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".har"
        )
        path, _ = QFileDialog.getSaveFileName(self, "导出 HAR", default, "HAR (*.har)")
        if not path:
            return
        try:
            saved = session.proxy_export_har(path)
            self._log_add("success", f"已导出 {saved.get('entries', 0)} 条请求: {saved.get('path', path)}", "API")
        except AutomationError as exc:
            self._log_add("error", str(exc), "API")

    def _on_proxy_result(self, event: dict) -> None:
        scope = event.get("scope", "")
        result = event.get("result", {})
        self._proxy_running = bool(result.get("active")) if scope == "proxy_start" else False
        self._sync_proxy_button()
        if scope == "proxy_start":
            ca = result.get("ca", {})
            state = "已运行" if result.get("active") else "未运行"
            if ca.get("trusted"):
                ca_text = "系统 CA"
            elif ca.get("installed"):
                ca_text = "仅用户 CA"
            else:
                ca_text = "CA 未安装"
            proxy = result.get("proxy", {})
            upstream = proxy.get("upstream_proxy") or {}
            upstream_text = (
                f" · 二级 {upstream.get('address', '')}"
                if upstream.get("enabled")
                else " · 直连"
            )
            self._proxy_state.setText(f"代理: {state} · {ca_text}{upstream_text}")
            self._set_proxy_ca_state(ca)
            if ca.get("trusted"):
                ca_hint = " CA 已安装到系统信任库。"
            elif ca.get("installed"):
                ca_hint = " CA 仅写入用户库，HTTPS 可能仍失败；请使用 root 或 SSL 绕过。"
            else:
                ca_hint = " CA 未安装，HTTPS 将失败。"
            self._log_add(
                "success",
                f"代理 {proxy.get('address', '')} 已启动{upstream_text}；HAR/端点可用。" + ca_hint,
                "API",
            )
            hint = result.get("hint", "")
            if hint:
                self._log_add("info", hint, "API")
        else:
            self._proxy_state.setText("代理: 未运行")
            ca = result.get("ca", {})
            if ca.get("active"):
                self._log_add(
                    "info",
                    "代理已停止；手动安装的证书仍在系统信任库中。",
                    "API",
                )
            else:
                if hasattr(self, "_proxy_ca_state"):
                    self._proxy_ca_state.setText("CA: 未安装")
                self._log_add("info", "代理已停止，全局代理与临时 CA 已清理。", "API")

    # ──────────────────────────────────────────────────────────────
    # APK analysis actions
    # ──────────────────────────────────────────────────────────────

    def _analysis_package_changed(self, text: str) -> None:
        self._cfg["last_package"] = text.strip()
        self._save_cfg()

    def _analysis_out_changed(self, text: str = "") -> None:
        self._cfg["output_dir"] = self._analysis_out.text().strip()
        self._save_cfg()

    def _jadx_changed(self, text: str = "") -> None:
        self._cfg["jadx_path"] = self._jadx_path.text().strip()
        self._save_cfg()

    def _analysis_use_target(self) -> None:
        self._analysis_package.setCurrentText(self._package_value())

    def _analysis_browse_out(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "选择分析输出目录", self._analysis_out.text())
        if path:
            self._analysis_out.setText(path)

    def _analysis_browse_jadx(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "选择 jadx 可执行文件", "", "Executable (*.bat *.cmd *.exe *);;All files (*)"
        )
        if path:
            self._jadx_path.setText(path)

    def _detect_jadx_clicked(self) -> None:
        path = detect_jadx(self._jadx_path.text().strip())
        if path:
            self._jadx_path.setText(path)
            self._log_add("success", f"找到 jadx: {path}", "APK")
        else:
            self._log_add(
                "warning",
                "未找到 jadx。点击「下载到项目」把 JADX 和 JRE 17 放到 tools/，或填写已有路径。",
                "APK",
            )

    def _download_jadx(self) -> None:
        self._log_add("info", "开始下载 JADX 到 tools/jadx（并准备 JRE 17）…", "APK")

        def log(message: str) -> None:
            self._q.put({"kind": "log", "level": "info", "msg": message, "tag": "jadx"})

        def worker():
            try:
                path = install_local_jadx(log=log)
                version = jadx_local_version(path)
                self._q.put({"kind": "jadx_ready", "path": path, "version": version})
            except Exception as exc:
                self._q.put({"kind": "jadx_failed", "message": f"{type(exc).__name__}: {exc}"})

        if self._submit("jadx_install", worker):
            self._log_add("info", "下载期间可继续使用其他页面；完成后会自动填入 jadx 路径。", "APK")
        else:
            self._log_add("warning", "JADX 下载任务已在运行。", "APK")

    def _analysis_open_out(self) -> None:
        self._open_dir(self._analysis_out.text().strip() or ANALYSIS_DIR)

    def _analysis_source_dir(self) -> str:
        result = self._analysis_result
        if not result:
            return ""
        candidates = []
        if result.decompiled_dir:
            candidates.append(result.decompiled_dir)
        if result.package:
            candidates.append(os.path.join(self._analysis_target_dir(result.package), "jadx"))
        for candidate in candidates:
            if candidate and os.path.isdir(candidate):
                return candidate
        return ""

    def _save_analysis_source(self) -> None:
        source = self._analysis_source_dir()
        if not source:
            self._log_add(
                "warning",
                "没有可保存的反编译源码：请先分析并勾选「反编译源码」，或确认 jadx 输出目录存在。",
                "APK",
            )
            return
        package = (self._analysis_result.package if self._analysis_result else "") or "apk"
        start = self._cfg.get("source_save_dir", "")
        if not start or not os.path.isdir(start):
            start = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DesktopLocation)
        if not start or not os.path.isdir(start):
            start = os.path.expanduser("~")
        parent = QFileDialog.getExistingDirectory(
            self, f"选择保存位置（将创建 {package}-sources）", start
        )
        if not parent:
            return
        base = f"{package}-sources"
        destination = os.path.join(parent, base)
        suffix = 2
        while os.path.exists(destination):
            destination = os.path.join(parent, f"{base}-{suffix}")
            suffix += 1
        self._cfg["source_save_dir"] = parent
        self._save_cfg()
        self._log_analysis(f"保存源码: {source} → {destination}")
        self._log_add("info", f"开始保存源码到 {destination}…", "APK")

        def worker():
            try:
                stats = export_source_tree(
                    source,
                    destination,
                    log=lambda message: self._q.put({"kind": "analysis_progress", "message": message}),
                )
                self._q.put({
                    "kind": "source_saved",
                    "destination": destination,
                    "stats": stats,
                })
            except Exception as exc:
                self._q.put({
                    "kind": "source_save_failed",
                    "message": f"{type(exc).__name__}: {exc}",
                })

        if not self._submit("save_source", worker):
            self._log_add("warning", "已有保存任务在运行，请稍候。", "APK")

    def _analysis_target_dir(self, package: str) -> str:
        root = self._analysis_out.text().strip() or ANALYSIS_DIR
        if not os.path.isabs(root):
            root = os.path.join(BASE_DIR, root)
        return os.path.join(root, package)

    def _dex_dump_dir(self, package: str) -> str:
        return os.path.join(self._analysis_target_dir(package), "dex_dump")

    def _dex_dump_paths(self, package: str) -> List[str]:
        root = self._dex_dump_dir(package)
        if not os.path.isdir(root):
            return []
        paths = []
        for base, _dirs, names in os.walk(root):
            for name in names:
                if name.lower().endswith(".dex"):
                    paths.append(os.path.join(base, name))
        return sorted(paths)

    def _open_dex_dump_dir(self) -> None:
        package = self._analysis_package.currentText().strip()
        if not valid_package(package):
            self._log_add("error", "请输入有效包名。", "APK")
            return
        root = self._dex_dump_dir(package)
        if not os.path.isdir(root):
            self._log_add("warning", f"脱壳目录尚未生成: {root}", "脱壳")
            return
        self._open_dir(root)

    def _scan_dex_dumps(self) -> None:
        package = self._analysis_package.currentText().strip()
        if not valid_package(package):
            self._log_add("error", "请输入有效包名。", "APK")
            return
        target = self._analysis_target_dir(package)
        if not self._dex_dump_paths(package):
            self._log_add("error", f"没有找到脱壳 DEX: {self._dex_dump_dir(package)}", "脱壳")
            return
        self._analysis_cancel = threading.Event()
        self._analysis_target = package
        self._btn_save_source.setEnabled(False)
        self._analysis_log.clear_all()
        jadx = self._jadx_path.text().strip()
        use_jadx = self._jadx_cb.isChecked()
        self._log_add(
            "info",
            f"{'反编译' if use_jadx else '扫描'}脱壳 DEX: {package}",
            "脱壳",
        )

        def worker():
            self._run_analysis_scan(package, [], target, jadx, use_jadx)

        self._submit("analysis", worker)

    def _run_analysis(self) -> None:
        package = self._analysis_package.currentText().strip()
        if not valid_package(package):
            self._log_add("error", "请输入有效包名。", "APK")
            return
        if not self._serial:
            self._log_add("error", "请先选择设备。", "APK")
            return
        target = self._analysis_target_dir(package)
        apk_dir = os.path.join(target, "apk")
        self._analysis_cancel = threading.Event()
        self._analysis_target = package
        self._btn_save_source.setEnabled(False)
        self._analysis_log.clear_all()
        self._log_add("info", f"开始拉取并分析 {package}", "APK")
        self._log_analysis(f"目标: {package}")
        self._log_analysis(f"输出: {target}")
        adb = Adb(self._adb_path_ent.text().strip(), self._serial)
        jadx = self._jadx_path.text().strip()
        use_jadx = self._jadx_cb.isChecked()

        def worker():
            self._q.put({"kind": "analysis_progress", "message": "正在拉取 APK…"})
            apks = adb.pull_apks(package, apk_dir)
            self._q.put({"kind": "analysis_progress", "message": f"已拉取 {len(apks)} 个 APK"})
            self._run_analysis_scan(package, apks, target, jadx, use_jadx)

        self._submit("analysis", worker)

    def _pull_apks_only(self) -> None:
        package = self._analysis_package.currentText().strip()
        if not valid_package(package):
            self._log_add("error", "请输入有效包名。", "APK")
            return
        if not self._serial:
            self._log_add("error", "请先选择设备。", "APK")
            return
        target = self._analysis_target_dir(package)
        adb = Adb(self._adb_path_ent.text().strip(), self._serial)

        def worker():
            self._q.put({"kind": "analysis_progress", "message": "正在拉取 APK…"})
            apks = adb.pull_apks(package, os.path.join(target, "apk"))
            self._q.put({"kind": "apks_pulled", "package": package, "apks": apks, "target": target})

        self._submit("pull", worker)

    def _rescan_apks(self) -> None:
        package = self._analysis_package.currentText().strip()
        if not valid_package(package):
            self._log_add("error", "请输入有效包名。", "APK")
            return
        target = self._analysis_target_dir(package)
        apk_dir = os.path.join(target, "apk")
        apks = sorted(
            os.path.join(apk_dir, name) for name in os.listdir(apk_dir)
            if name.lower().endswith(".apk")
        ) if os.path.isdir(apk_dir) else []
        dumped = self._dex_dump_paths(package)
        if not apks and not dumped:
            self._log_add("error", f"未找到已拉取的 APK 或脱壳 DEX: {target}", "APK")
            return
        self._analysis_cancel = threading.Event()
        self._analysis_target = package
        self._btn_save_source.setEnabled(False)
        self._analysis_log.clear_all()
        self._log_add(
            "info",
            f"重新扫描 {package} · {len(apks)} 个 APK · {len(dumped)} 个脱壳 DEX",
            "APK",
        )
        jadx = self._jadx_path.text().strip()
        use_jadx = self._jadx_cb.isChecked()

        def worker():
            self._run_analysis_scan(package, apks, target, jadx, use_jadx)

        self._submit("analysis", worker)

    def _run_analysis_scan(self, package, apks, target, jadx, use_jadx) -> None:
        dump_dir = os.path.join(target, "dex_dump")
        has_dumps = os.path.isdir(dump_dir) and any(
            name.lower().endswith(".dex")
            for _base, _dirs, names in os.walk(dump_dir)
            for name in names
        )
        if not apks and not has_dumps:
            self._q.put({"kind": "analysis_error", "message": "没有可分析的 APK 或脱壳 DEX。"})
            return
        custom_rules = load_custom_rules(CUSTOM_RULES_FILE)
        if custom_rules:
            self._q.put({
                "kind": "analysis_progress",
                "message": f"加载自定义规则 {len(custom_rules)} 条 ({CUSTOM_RULES_FILE})",
            })
        result = analyze(
            package,
            apks,
            target,
            jadx_path=jadx,
            use_jadx=use_jadx,
            custom_rules=custom_rules,
            cancel=self._analysis_cancel,
            log=lambda message: self._q.put({"kind": "analysis_progress", "message": message}),
        )
        self._q.put({"kind": "analysis_done", "result": result, "target": target})

    def _on_analysis_progress(self, event: dict) -> None:
        self._log_analysis(event.get("message", ""))

    def _on_analysis_done(self, event: dict) -> None:
        result: AnalysisResult = event["result"]
        target = event.get("target", "")
        self._analysis_result = result
        self._analysis_apks = list(result.apk_files)
        self._analysis_target = result.package
        self._findings = result.findings
        counts = result.counts()
        summary = " · ".join(f"{key} {value}" for key, value in counts.items()) or "无发现"
        dumped_count = len(result.dumped_dex_files)
        if dumped_count:
            summary += f" · 脱壳 {dumped_count}"
        if result.dumped_decompiled_dir:
            summary += (
                f" · 源码 +{result.merged_java_files}"
                f"/~{result.overwritten_java_files}"
            )
        native_summary = (result.native or {}).get("summary") or {}
        if native_summary.get("libraries"):
            summary += f" · Native {native_summary['libraries']} 个 .so"
        self._analysis_summary.setText(f"{len(result.findings)} 条 · {summary}")
        self._render_findings()
        if dumped_count:
            self._log_analysis(f"本次纳入 {dumped_count} 个运行时脱壳 DEX")
        if result.dumped_decompiled_dir:
            self._log_analysis(
                f"脱壳 DEX 反编译: {result.dumped_java_files} 个 .java，"
                f"新增 {result.merged_java_files}，覆盖 {result.overwritten_java_files}"
            )
        json_path = os.path.join(target, "findings.json")
        html_path = os.path.join(target, "report.html")
        try:
            export_json(result, json_path)
            export_html(result, html_path)
            self._log_analysis(f"报告已写入: {json_path}")
            self._log_analysis(f"HTML 报告: {html_path}")
        except (OSError, UnicodeError) as exc:
            self._log_analysis(f"报告写入失败: {exc}")
        for error in result.errors:
            self._log_analysis(f"错误: {error}")
        self._log_add(
            "success" if result.findings else "info",
            f"分析完成: {len(result.findings)} 条命中，扫描 {result.scanned_files} 个文件，"
            f"耗时 {result.elapsed:.1f}s",
            "APK",
        )
        self._btn_cancel_analysis.setEnabled(False)
        self._btn_analyze.setEnabled(True)
        self._btn_save_source.setEnabled(bool(self._analysis_source_dir()))

    def _on_analysis_error(self, event: dict) -> None:
        message = event.get("message", "")
        self._log_analysis(f"分析失败: {message}")
        self._log_add("error", f"分析失败: {message}", "APK")
        self._btn_cancel_analysis.setEnabled(False)
        self._btn_analyze.setEnabled(True)

    def _on_dex_dump(self, event: dict) -> None:
        path = str(event.get("path", ""))
        error = str(event.get("error", ""))
        if error:
            self._log_add("warning", f"脱壳 DEX 未保存: {error}", "脱壳")
            return
        size = int(event.get("size", 0) or 0) / (1024 * 1024)
        source = str(event.get("source", "") or "anonymous")
        if len(source) > 120:
            source = "…" + source[-119:]
        if event.get("duplicate"):
            self._log_add("info", f"脱壳 DEX 已存在: {path}", "脱壳")
            return
        if event.get("saved"):
            message = f"脱壳 DEX 已保存: {path} · {size:.1f} MB · {source}"
            self._log_add("success", message, "脱壳")
            self._log_analysis(message)
            return
        self._log_add("warning", f"脱壳 DEX 消息未保存: {path or '无路径'}", "脱壳")

    def _log_analysis(self, message: str) -> None:
        if hasattr(self, "_analysis_log"):
            self._analysis_log.add("info", message, "APK")

    def _cancel_analysis(self) -> None:
        if "analysis" not in self._busy:
            return
        self._analysis_cancel.set()
        self._log_analysis("收到取消请求，将在当前文件扫描结束后停止…")
        self._log_add("warning", "正在取消 APK 分析…", "APK")

    def _render_findings(self) -> None:
        if not hasattr(self, "_finding_tree"):
            return
        needle = self._finding_filter.text().strip().lower()
        self._finding_tree.clear()
        shown = 0
        if self._analysis_result:
            c = THEMES[self._theme_name]
            for finding in self._analysis_result.sorted_findings():
                haystack = f"{finding.rule} {finding.file} {finding.match} {finding.context}".lower()
                if needle and needle not in haystack:
                    continue
                if shown >= 3000:
                    break
                item = QTreeWidgetItem([
                    finding.severity, finding.rule, os.path.basename(finding.file),
                    str(finding.line) if finding.line > 0 else "-", finding.match[:160],
                ])
                item.setToolTip(2, finding.file)
                item.setToolTip(4, finding.match)
                item.setData(0, Qt.ItemDataRole.UserRole, finding)
                color = {
                    "critical": "#f87171", "high": "#fb923c", "medium": "#fbbf24",
                    "low": "#60a5fa", "info": c["text3"],
                }.get(finding.severity.lower(), c["text2"])
                item.setForeground(0, QBrush(QColor(color)))
                self._finding_tree.addTopLevelItem(item)
                shown += 1
        if shown >= 3000:
            self._log_analysis("结果超过 3000 条，仅显示前 3000 条；完整结果见 findings.json")

    def _finding_selection_changed(self) -> None:
        item = self._finding_tree.currentItem()
        if not item:
            self._analysis_detail.clear()
            return
        finding: Finding = item.data(0, Qt.ItemDataRole.UserRole)
        if not finding:
            return
        location = f"{finding.file}:{finding.line}" if finding.line > 0 else finding.file
        text = (
            f"[{finding.severity.upper()}] {finding.rule}\n"
            f"{location}\n\n"
            f"匹配: {finding.match}\n\n"
            f"{finding.description}\n\n"
            f"上下文:\n{finding.context}"
        )
        self._analysis_detail.setPlainText(text)

    def _export_analysis(self, kind: str) -> None:
        if not self._analysis_result:
            self._log_add("warning", "尚无可导出的分析结果。", "APK")
            return
        if kind == "html":
            default = os.path.join(
                self._analysis_target_dir(self._analysis_target), "report.html"
            )
            path, _ = QFileDialog.getSaveFileName(self, "导出 HTML 报告", default, "HTML (*.html)")
            if path:
                try:
                    export_html(self._analysis_result, path)
                    self._log_add("success", f"HTML 报告已导出: {path}", "APK")
                except (OSError, UnicodeError) as exc:
                    self._log_add("error", f"导出失败: {exc}", "APK")
        else:
            default = os.path.join(
                self._analysis_target_dir(self._analysis_target), "findings.json"
            )
            path, _ = QFileDialog.getSaveFileName(self, "导出 JSON", default, "JSON (*.json)")
            if path:
                try:
                    export_json(self._analysis_result, path)
                    self._log_add("success", f"JSON 已导出: {path}", "APK")
                except (OSError, UnicodeError) as exc:
                    self._log_add("error", f"导出失败: {exc}", "APK")

    def _open_dir(self, path: str) -> None:
        if not path:
            path = BASE_DIR
        if not os.path.isabs(path):
            path = os.path.join(BASE_DIR, path)
        if not os.path.exists(path):
            self._log_add("warning", f"目录不存在: {path}", "文件")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    # ──────────────────────────────────────────────────────────────
    # Logcat actions
    # ──────────────────────────────────────────────────────────────

    def _start_logcat(self) -> None:
        if self._logcat_thread is not None and self._logcat_thread.is_alive():
            return
        if not self._serial:
            self._log_add("error", "请先选择在线设备。", "Logcat")
            return
        package = self._package_value()
        use_pid = self._logcat_pid_cb.isChecked()
        if use_pid and not valid_package(package):
            self._log_add("error", "按 PID 过滤需要先设置目标包名，或取消勾选。", "Logcat")
            return
        adb = Adb(self._adb_path_ent.text().strip(), self._serial)
        stop_event = threading.Event()
        self._logcat_stop = stop_event
        self._logcat_proc = {}
        level = self._logcat_level.currentText()
        tag = self._logcat_tag.text().strip()
        text = self._logcat_text.text().strip()
        self._cfg["logcat_level"] = level
        self._save_cfg()

        def on_line(entry):
            self._q.put({"kind": "logcat_line", "entry": entry})

        def worker():
            pid = None
            try:
                if use_pid:
                    pid = adb.pidof(package)
                    if not pid:
                        self._q.put({
                            "kind": "error",
                            "scope": "logcat",
                            "message": f"{package} 未运行，无法按 PID 过滤。",
                        })
                        return
                adb.logcat_stream(
                    on_line, stop_event, pid=pid, min_level=level,
                    tag_filter=tag, text_filter=text, proc_holder=self._logcat_proc,
                )
            except AdbError as exc:
                self._q.put({"kind": "error", "scope": "logcat", "message": str(exc)})
            except Exception as exc:
                self._q.put({"kind": "error", "scope": "logcat", "message": f"{type(exc).__name__}: {exc}"})
            finally:
                self._q.put({"kind": "logcat_stopped"})

        thread = threading.Thread(target=worker, name="badger-logcat", daemon=True)
        self._logcat_thread = thread
        thread.start()
        self._btn_logcat_start.setEnabled(False)
        self._btn_logcat_stop.setEnabled(True)
        scope = f"PID({package})" if use_pid else "全设备"
        self._logcat_scope = scope
        self._logcat_status.setText(f"启动中 · {scope} · level {level}")
        self._log_add("info", f"Logcat 已启动 ({scope}, level {level})", "Logcat")

    def _stop_logcat(self) -> None:
        self._logcat_stop.set()
        proc = self._logcat_proc.get("proc")
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass
        self._logcat_status.setText("正在停止…")
        self._log_add("info", "正在停止 Logcat…", "Logcat")

    def _on_logcat_stopped(self) -> None:
        self._logcat_thread = None
        self._logcat_proc = {}
        self._logcat_status.setText("已停止")
        self._btn_logcat_start.setEnabled(True)
        self._btn_logcat_stop.setEnabled(False)
        self._log_add("info", "Logcat 已停止", "Logcat")

    def _on_logcat_line(self, entry: dict) -> None:
        if source_text(self._logcat_status).startswith("启动中"):
            self._logcat_status.setText(f"运行中 · {getattr(self, '_logcat_scope', '')} · level {self._logcat_level.currentText()}")
        level = entry.get("level", "I")
        level_name = {
            "V": "debug", "D": "debug", "I": "info", "W": "warning",
            "E": "error", "F": "error", "S": "debug",
        }.get(level, "info")
        message = f"{entry.get('pid', '')} {entry.get('tag', '')}: {entry.get('msg', '')}"
        self._logcat_view.add(level_name, message, level)

    def _clear_logcat(self) -> None:
        self._logcat_view.clear_all()
        if not self._serial:
            return
        adb = Adb(self._adb_path_ent.text().strip(), self._serial)

        def worker():
            adb.clear_logcat()
            self._q.put({"kind": "logcat_cleared"})

        self._submit("logcat_clear", worker)

    def _export_logcat(self) -> None:
        text = self._logcat_view.records_text()
        if not text:
            self._log_add("warning", "Logcat 为空。", "Logcat")
            return
        default = os.path.join(
            ANALYSIS_DIR, "logcat_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".txt"
        )
        path, _ = QFileDialog.getSaveFileName(self, "导出 Logcat", default, "Text (*.txt)")
        if path:
            try:
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(text)
                self._log_add("success", f"Logcat 已导出: {path}", "Logcat")
            except (OSError, UnicodeError) as exc:
                self._log_add("error", f"导出失败: {exc}", "Logcat")

    # ──────────────────────────────────────────────────────────────
    # Runtime log actions
    # ──────────────────────────────────────────────────────────────

    def _log_add(self, level: str, message: str, tag: str = "Badger") -> None:
        if hasattr(self, "_log_view"):
            self._log_view.add(level, message, tag)
        if tag == "MCP":
            for line in str(message).splitlines():
                if line.strip():
                    mcp_note(line.strip())

    def _log_level_changed(self, _index: int = 0) -> None:
        if not hasattr(self, "_log_view"):
            return
        level = self._log_level_combo.currentData()
        self._log_view.set_min_level(str(level or "debug"))

    def _copy_logs(self) -> None:
        text = self._log_view.records_text() if hasattr(self, "_log_view") else ""
        if text:
            QApplication.clipboard().setText(text)
            self._log_add("info", "运行日志已复制", "剪贴板")

    def _export_logs(self) -> None:
        text = self._log_view.records_text() if hasattr(self, "_log_view") else ""
        if not text:
            return
        default = os.path.join(
            ANALYSIS_DIR, "badger_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".log"
        )
        path, _ = QFileDialog.getSaveFileName(self, "导出运行日志", default, "Log (*.log *.txt)")
        if path:
            try:
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(text)
                self._log_add("success", f"日志已导出: {path}", "日志")
            except (OSError, UnicodeError) as exc:
                self._log_add("error", f"导出失败: {exc}", "日志")

    def _clear_logs(self) -> None:
        if hasattr(self, "_log_view"):
            self._log_view.clear_all()

    # ──────────────────────────────────────────────────────────────
    # Queue pump
    # ──────────────────────────────────────────────────────────────

    def _tick(self) -> None:
        for _ in range(400):
            try:
                event = self._q.get_nowait()
            except queue.Empty:
                break
            try:
                self._handle_event(event)
            except Exception as exc:
                self._log_add("error", f"界面事件处理失败: {type(exc).__name__}: {exc}", "UI")
                self._log_add("debug", traceback.format_exc(), "UI")
        self._pump_mcp_console()

    def _on_emulator_ready(self, event: dict) -> None:
        serial = event.get("serial", "")
        if not event.get("booted", False):
            self._auto_emu_log.setText(f"ADB 已注册但 boot 未确认: {serial}")
            self._log_add("error", f"模拟器 {serial} 尚未完成 boot，未切换设备", "模拟器")
            return
        self._pending_emulator_serial = ""
        self._emulator_serial = serial
        self._cfg["device_serial"] = serial
        self._save_cfg()
        if event.get("reused"):
            self._auto_emu_log.setText(f"复用已运行的模拟器: {serial}")
            self._log_add("info", f"AVD 已在运行，直接切换到 {serial}", "模拟器")
        else:
            self._auto_emu_log.setText(f"已启动并完成 boot: {serial}")
            self._log_add("success", f"模拟器可用: {serial}，正在刷新设备列表", "模拟器")
        if event.get("cleaned"):
            self._log_add(
                "info",
                f"已清理失效的模拟器连接: {', '.join(event['cleaned'])}",
                "ADB",
            )
        self._refresh_devices()

    def _handle_event(self, event: dict) -> None:
        kind = event.get("kind") or event.get("type")
        if kind == "log":
            self._log_add(event.get("level", "info"), event.get("msg", ""), event.get("tag", "Frida"))
        elif kind == "dex_dump":
            self._on_dex_dump(event)
        elif kind == "http":
            self._on_http(event)
        elif kind == "crypto":
            self._on_crypto_event(event)
        elif kind == "proxy_result":
            self._on_proxy_result(event)
        elif kind == "proxy_ca_result":
            self._on_proxy_ca_result(event)
        elif kind == "cert_result":
            self._on_cert_result(event)
        elif kind == "script_loaded":
            self._on_script_loaded(event)
        elif kind == "script_unloaded":
            self._on_script_unloaded(event)
        elif kind == "detached":
            self._on_session_lost(event)
        elif kind == "frida_connected":
            name = event.get("name") or event.get("device_id", "")
            self._set_status("frida", True, f"Frida 连接: {name or '已连接'}")
            self._log_add("success", f"Frida 已连接: {name or event.get('device_id', '')}", "Frida")
        elif kind == "busy":
            name = event.get("name", "")
            if event.get("active"):
                self._busy.add(name)
            else:
                self._busy.discard(name)
            self._update_buttons()
            if name == "start" and not event.get("active"):
                self._set_session_ui(self._session_active)
            if name == "analysis" and not event.get("active"):
                self._btn_cancel_analysis.setEnabled(False)
                self._btn_analyze.setEnabled(True)
        elif kind == "error":
            self._on_error(event)
        elif kind == "devices":
            self._on_devices(event)
        elif kind == "device_info":
            self._on_device_info(event)
        elif kind == "apps":
            self._on_apps(event)
        elif kind == "frida_server_result":
            self._on_frida_server_result(event)
        elif kind == "start_result":
            self._on_start_result(event)
        elif kind == "stop_result":
            self._on_stop_result()
        elif kind == "app_launched":
            self._foreground = event.get("foreground", "")
            self._current_pid = event.get("pid")
            self._log_add(
                "success",
                f"{event.get('package', '')} 已启动 · 前台 {self._foreground or '-'} · PID {self._current_pid or '-'}",
                "ADB",
            )
            self._update_session_detail()
        elif kind == "app_stopped":
            self._log_add("info", f"{event.get('package', '')} 已强制停止", "ADB")
            self._foreground = ""
            self._update_session_detail()
        elif kind == "analysis_progress":
            self._on_analysis_progress(event)
        elif kind == "analysis_done":
            self._on_analysis_done(event)
        elif kind == "analysis_error":
            self._on_analysis_error(event)
        elif kind == "source_saved":
            destination = event.get("destination", "")
            stats = event.get("stats", {})
            size = stats.get("bytes", 0) / (1024 * 1024)
            message = (
                f"源码已保存: {destination} · {stats.get('files', 0)} 个文件 · "
                f"{stats.get('java_files', 0)} 个 .java · {size:.1f} MB"
            )
            self._log_analysis(message)
            self._log_add("success", message, "APK")
        elif kind == "source_save_failed":
            message = f"保存源码失败: {event.get('message', '')}"
            self._log_analysis(message)
            self._log_add("error", message, "APK")
        elif kind == "jadx_ready":
            path = str(event.get("path", ""))
            self._jadx_path.setText(path)
            self._cfg["jadx_path"] = path
            self._save_cfg()
            self._log_add(
                "success",
                f"本地 JADX 已就绪: {path} · {event.get('version', '')}",
                "APK",
            )
        elif kind == "jadx_failed":
            self._log_add("error", f"下载 JADX 失败: {event.get('message', '')}", "APK")
        elif kind == "mcp_selftest":
            self._on_mcp_selftest(event)
        elif kind == "mcp_http_started":
            self._on_mcp_http_started(event)
        elif kind == "mcp_http_failed":
            self._on_mcp_http_failed(event)
        elif kind == "avds":
            self._on_avds(event)
        elif kind == "emulator_started":
            self._on_emulator_started(event)
        elif kind == "emulator_ready":
            self._on_emulator_ready(event)
        elif kind == "emulator_wait_failed":
            message = event.get("message", "等待失败")
            first_line = message.splitlines()[0] if message else "等待失败"
            self._auto_emu_log.setText(first_line)
            self._log_add("error", message, "模拟器")
        elif kind == "emulator_stopped":
            if event.get("serial") == self._emulator_serial:
                self._emulator_process = None
                self._emulator_avd = ""
                self._emulator_serial = ""
                self._pending_emulator_serial = ""
            self._auto_emu_log.setText("模拟器已停止")
            self._log_add("info", f"{event.get('serial', '')} 已停止: {event.get('output', '')}", "模拟器")
            self._refresh_devices()
        elif kind == "mumu_ready":
            self._on_mumu_ready(event)
        elif kind == "mumu_failed":
            self._log_add("error", f"MuMu 启动/连接失败: {event.get('message', '')}", "MuMu")
        elif kind == "auto_connected":
            address = event.get("address", "")
            output = event.get("output", "")
            if event.get("ok"):
                serial = str(event.get("serial") or address)
                self._cfg["device_serial"] = serial
                self._cfg["adb_connect_addr"] = address
                self._save_cfg()
                self._log_add("success", f"adb connect {address}: {output}", "ADB")
                if hasattr(self, "_adb_connect_ent"):
                    self._adb_connect_ent.setText(address)
                self._refresh_devices()
            else:
                self._log_add("warning", f"adb connect {address} 未成功: {output}", "ADB")
        elif kind == "emulators_probed":
            self._on_emulators_probed(event)
        elif kind == "auto_installed":
            self._log_add("success", f"{os.path.basename(event.get('apk', ''))} 安装完成: {event.get('output', '')}", "模拟器")
            self._refresh_device_info()
        elif kind == "apks_pulled":
            apks = event.get("apks", [])
            target = event.get("target", "")
            self._analysis_apks = list(apks)
            self._log_add("success", f"已拉取 {len(apks)} 个 APK 到 {target}", "APK")
            self._log_analysis(f"已拉取 {len(apks)} 个 APK 到 {os.path.join(target, 'apk')}")
        elif kind == "logcat_line":
            self._on_logcat_line(event.get("entry", {}))
        elif kind == "logcat_stopped":
            self._on_logcat_stopped()
        elif kind == "logcat_cleared":
            self._log_add("info", "设备 Logcat 缓冲区已清空", "Logcat")
        else:
            self._log_add("debug", f"未知事件: {event}", "UI")

    def _on_error(self, event: dict) -> None:
        scope = event.get("scope", "")
        message = event.get("message", "")
        if scope in ("start", "stop"):
            self._stop_requested = False
            self._session_active = False
            self._current_pid = None
            self._injected = set()
            self._set_session_ui(False)
            self._set_status("frida", False, "Frida 连接: 失败")
            self._set_status("app", None, "应用会话: 未启动")
            self._log_add("error", message, "Frida")
        elif scope in ("analysis", "pull"):
            self._on_analysis_error(event)
        elif scope == "mcp_test":
            self._btn_mcp_test.setEnabled(True)
            self._auto_mcp_state.setText("自检失败")
            self._auto_mcp_hint.setText(message)
            self._log_add("error", f"MCP 自检失败: {message}", "MCP")
        elif scope == "logcat":
            self._log_add("error", message, "Logcat")
            self._logcat_status.setText("错误")
        elif scope == "frida_server":
            self._set_status("frida", False, "Frida 连接: server 未启动")
            self._log_add("error", message, "Frida")
        elif scope == "devices":
            self._device_online = False
            self._set_status("adb", False, "ADB 设备: 检测失败")
            self._device_info_lbl.setText(message)
            self._update_buttons()
            if message != self._last_devices_error:
                self._last_devices_error = message
                self._log_add("error", message, "ADB")
        elif scope == "emulator_start":
            self._pending_emulator_serial = ""
            self._auto_emu_log.setText(f"模拟器启动失败: {message}")
            self._log_add("error", message, "模拟器")
        elif scope == "emulator_probe":
            self._log_add("error", f"模拟器探测失败: {message}", "模拟器")
        elif scope == "auto_connect":
            self._log_add("error", f"adb connect 失败: {message}", "模拟器")
        elif scope in ("proxy_start", "proxy_stop"):
            if scope == "proxy_start":
                self._proxy_running = False
            self._proxy_state.setText("代理: 失败")
            self._sync_proxy_button()
            self._log_add("error", message, "API")
        else:
            self._log_add("error", message, scope or "Badger")
        tb = event.get("traceback")
        if tb:
            self._log_add("debug", tb, "Traceback")

    def _shutdown_cleanup(self) -> None:
        """Stop proxy/debugging once, synchronously, before the window dies.

        Closing the GUI must leave the device without the global HTTP proxy
        and without an adb reverse tunnel; otherwise the next launch silently
        inherits a dead proxy and every app request fails.
        """
        if self._shutdown_done:
            return
        self._shutdown_done = True
        for name in ("_timer", "_device_timer"):
            timer = getattr(self, name, None)
            if timer is not None:
                timer.stop()
        self._logcat_stop.set()
        proc = self._logcat_proc.get("proc")
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            self._adbspy_stop()
        except Exception:
            pass
        try:
            self._stop_mcp_http(silent=True)
        except Exception:
            pass
        session = self._api_session
        if session is not None:
            try:
                session.proxy_stop()
            except Exception:
                pass
            try:
                session.close()
            except Exception:
                pass
        try:
            self._frida.stop()
        except Exception:
            pass
        self._proxy_running = False

    def closeEvent(self, event) -> None:
        self._save_cfg()
        self._shutdown_cleanup()
        event.accept()
