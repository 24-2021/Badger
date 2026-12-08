"""Offline Android client security audit primitives for Badger.

The rules and check IDs follow the Android client security test guide shipped
with the project (``安卓安全测试/Android客户端安全.pdf``).  Everything in this
module is read-only: APK files are inspected in place, decompiled sources are
only read, and device commands are limited to metadata, directory listings and
grep.  No component is launched and no file is modified.
"""
from __future__ import annotations

import json
import os
import re
import struct
import time
import zipfile
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit

from .adb import valid_package
from .app_paths import REPORT_EXTENSIONS, resolve_output_path
from .native_analysis import audit_elf_bytes


ANDROID_NS = "http://schemas.android.com/apk/res/android"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATUS_ORDER = {"not_tested": 0, "pass": 1, "manual": 2, "fail": 3}

MAX_SOURCE_FILES = 60000
MAX_SOURCE_BYTES = 300 * 1024 * 1024
MAX_SOURCE_FILE_BYTES = 4 * 1024 * 1024
MAX_FINDINGS = 400
MAX_NATIVE_BYTES = 24 * 1024 * 1024


CHECKS: List[Dict[str, Any]] = [
    {
        "id": "2.1.1",
        "category": "2.1 逆向工程防护",
        "title": "完整性校验",
        "severity": "high",
        "manual": True,
        "tools": ["source_security_audit", "apk_security_audit"],
        "how": "检查是否存在签名/摘要校验逻辑；篡改 APK 或 DEX 后重装，确认应用拒绝运行。",
        "recommendation": "发布包校验签名摘要与关键资源哈希，异常时终止敏感流程。",
    },
    {
        "id": "2.1.2",
        "category": "2.1 逆向工程防护",
        "title": "签名校验",
        "severity": "high",
        "manual": True,
        "tools": ["apk_security_audit"],
        "how": "确认运行时校验签名证书；用不同证书重签名后安装，观察是否拒绝。",
        "recommendation": "在 Native 或服务端校验签名证书哈希，不要只依赖 Java 层。",
    },
    {
        "id": "2.1.3",
        "category": "2.1 逆向工程防护",
        "title": "DEX 加密与动态调试",
        "severity": "high",
        "manual": True,
        "tools": ["apk_security_audit", "frida_session_start"],
        "how": "识别壳/加固特征；用 Frida 附加并 dump DEX，确认是否可轻易还原。",
        "recommendation": "使用成熟加固方案并校验运行时内存完整性。",
    },
    {
        "id": "2.1.4",
        "category": "2.1 逆向工程防护",
        "title": "Native 加固与调试",
        "severity": "high",
        "manual": True,
        "tools": ["apk_security_audit", "frida_session_start"],
        "how": "检查 .so 是否 strip、是否可被 IDA/Ghidra 直接分析；附加调试器观察反调试。",
        "recommendation": "移除符号、开启栈保护，并加入反调试/完整性校验。",
    },
    {
        "id": "2.1.5",
        "category": "2.1 逆向工程防护",
        "title": "动态注入防护",
        "severity": "high",
        "manual": True,
        "tools": ["frida_server_start", "frida_session_start"],
        "how": "尝试 Frida/Xposed 注入；确认应用是否检测 hook、调试端口或异常模块。",
        "recommendation": "检测常见注入框架与调试状态，关键逻辑放到服务端。",
    },
    {
        "id": "2.1.6",
        "category": "2.1 逆向工程防护",
        "title": "模拟器检测",
        "severity": "medium",
        "manual": True,
        "tools": ["device_security_audit", "adb_shell"],
        "how": "在模拟器运行敏感流程，确认是否限制；检查 Build/传感器/文件特征。",
        "recommendation": "对高风险业务启用模拟器检测，但不要作为唯一防线。",
    },
    {
        "id": "2.1.7",
        "category": "2.1 逆向工程防护",
        "title": "Root 检测",
        "severity": "medium",
        "manual": True,
        "tools": ["device_security_audit", "frida_session_start"],
        "how": "在已 Root 设备运行；用 Frida 隐藏 su/root 后确认检测是否可绕过。",
        "recommendation": "多维度检测 Root，并把风控结果交给服务端决策。",
    },
    {
        "id": "2.2.1",
        "category": "2.2 本地数据",
        "title": "内存敏感信息",
        "severity": "high",
        "manual": True,
        "tools": ["frida_session_start", "capture_poll"],
        "how": "在登录/支付后 dump 内存字符串，检查密码、令牌、密钥是否长期驻留。",
        "recommendation": "敏感数据用后清零，避免不可变 String 长期持有。",
    },
    {
        "id": "2.2.2",
        "category": "2.2 本地数据",
        "title": "SQLite 明文敏感信息",
        "severity": "high",
        "manual": False,
        "tools": ["device_security_audit"],
        "how": "枚举 databases/*.db，检查权限；导出后查看是否存在明文账号、令牌、手机号。",
        "recommendation": "敏感字段加密或使用 SQLCipher，数据库目录权限保持 700。",
    },
    {
        "id": "2.2.3",
        "category": "2.2 本地数据",
        "title": "SharedPreferences 明文敏感信息",
        "severity": "high",
        "manual": False,
        "tools": ["device_security_audit", "source_security_audit"],
        "how": "枚举 shared_prefs/*.xml，检查是否保存密码、token、手机号等明文。",
        "recommendation": "使用 EncryptedSharedPreferences 或 Keystore 派生密钥加密。",
    },
    {
        "id": "2.3.1",
        "category": "2.3 加密",
        "title": "密钥硬编码",
        "severity": "high",
        "manual": False,
        "tools": ["source_security_audit", "analysis_search"],
        "how": "搜索 SecretKeySpec/IvParameterSpec/字符串常量中的密钥与 IV。",
        "recommendation": "密钥放入 Android Keystore 或由服务端下发，禁止硬编码。",
    },
    {
        "id": "2.3.2",
        "category": "2.3 加密",
        "title": "算法配置",
        "severity": "high",
        "manual": False,
        "tools": ["source_security_audit", "analysis_search"],
        "how": "检查 AES 是否使用 ECB、密钥长度是否不足、是否使用 DES/3DES。",
        "recommendation": "使用 AES-GCM 或 AES-CBC + 随机 IV，密钥至少 128 位。",
    },
    {
        "id": "2.4.1",
        "category": "2.4 IPC",
        "title": "导出 Provider 目录遍历",
        "severity": "high",
        "manual": True,
        "tools": ["apk_security_audit", "adb_shell"],
        "how": "对导出 Provider 使用 content query/read 构造 ../ 路径，确认是否越界读取。",
        "recommendation": "使用 FileProvider 并严格校验 canonical path，禁止导出无权限 Provider。",
    },
    {
        "id": "2.4.2",
        "category": "2.4 IPC",
        "title": "导出 Provider SQL 注入",
        "severity": "high",
        "manual": True,
        "tools": ["apk_security_audit", "source_security_audit", "adb_shell"],
        "how": "向导出 Provider 的 query/selection 注入单引号与 UNION，观察报错或数据变化。",
        "recommendation": "使用参数化查询，拒绝拼接 selection，导出 Provider 加 signature 权限。",
    },
    {
        "id": "2.4.3",
        "category": "2.4 IPC",
        "title": "导出 Provider 数据泄露",
        "severity": "high",
        "manual": True,
        "tools": ["apk_security_audit", "adb_shell"],
        "how": "枚举导出 Provider 的 authorities 与路径，尝试 query 读取账号/令牌等数据。",
        "recommendation": "仅导出必要 Provider，使用细粒度权限并限制 URI 路径。",
    },
    {
        "id": "2.4.4",
        "category": "2.4 IPC",
        "title": "导出 Activity/Service DoS",
        "severity": "medium",
        "manual": True,
        "tools": ["apk_security_audit", "adb_shell"],
        "how": "在授权前提下向导出组件发送空/畸形 Intent，观察是否崩溃或卡死。",
        "recommendation": "校验 Intent 参数与调用方权限，关键组件不导出。",
    },
    {
        "id": "2.4.5",
        "category": "2.4 IPC",
        "title": "动态全局 BroadcastReceiver",
        "severity": "medium",
        "manual": True,
        "tools": ["source_security_audit", "adb_shell"],
        "how": "检查 registerReceiver 是否使用全局 action 且未校验来源；发送伪造广播验证。",
        "recommendation": "使用应用内 action、签名权限或 LocalBroadcastManager。",
    },
    {
        "id": "2.5.1",
        "category": "2.5 通信",
        "title": "ALLOW_ALL_HOSTNAME_VERIFIER / 自定义 HostnameVerifier",
        "severity": "high",
        "manual": False,
        "tools": ["source_security_audit", "analysis_search"],
        "how": "搜索 HostnameVerifier 实现，确认 verify 是否恒返回 true。",
        "recommendation": "使用系统默认主机名校验，禁止信任所有主机名。",
    },
    {
        "id": "2.5.2",
        "category": "2.5 通信",
        "title": "X509TrustManager 证书校验",
        "severity": "high",
        "manual": False,
        "tools": ["source_security_audit", "analysis_search"],
        "how": "搜索 checkServerTrusted 空实现或自定义 TrustManager。",
        "recommendation": "使用系统 TrustManager，必要时只做证书 pinning。",
    },
    {
        "id": "2.5.3",
        "category": "2.5 通信",
        "title": "HTTP 明文传输",
        "severity": "high",
        "manual": False,
        "tools": ["apk_security_audit", "traffic_security_audit", "proxy_start"],
        "how": "抓包检查 http:// 请求与 usesCleartextTraffic/networkSecurityConfig。",
        "recommendation": "全站 HTTPS，targetSdk>=28 禁用明文，配置 networkSecurityConfig。",
    },
    {
        "id": "2.5.4",
        "category": "2.5 通信",
        "title": "WebView SSL 校验",
        "severity": "high",
        "manual": False,
        "tools": ["source_security_audit", "analysis_search"],
        "how": "检查 onReceivedSslError 是否调用 proceed，以及是否 addJavascriptInterface。",
        "recommendation": "SSL 错误时取消加载，移除不必要的 JS 接口并限制域名。",
    },
    {
        "id": "2.5.5",
        "category": "2.5 通信",
        "title": "证书/私钥明文打包",
        "severity": "high",
        "manual": False,
        "tools": ["apk_security_audit"],
        "how": "检查 assets/res/raw 中是否包含 .pem/.p12/.jks/.key 或私钥内容。",
        "recommendation": "不要在客户端打包私钥或客户端证书，改用 Keystore。",
    },
    {
        "id": "2.5.6",
        "category": "2.5 通信",
        "title": "敏感数据明文传输",
        "severity": "high",
        "manual": False,
        "tools": ["traffic_security_audit", "crypto_analyze"],
        "how": "抓包检查请求/响应中的密码、token、手机号、身份证号是否明文。",
        "recommendation": "敏感字段使用 TLS + 应用层加密，避免放入 URL。",
    },
    {
        "id": "2.6.1",
        "category": "2.6 会话",
        "title": "设备绑定",
        "severity": "medium",
        "manual": True,
        "tools": ["traffic_security_audit", "adb_shell"],
        "how": "登录后把 token 复制到另一台设备/模拟器，确认是否失效。",
        "recommendation": "token 绑定设备指纹并支持服务端吊销。",
    },
    {
        "id": "2.6.2",
        "category": "2.6 会话",
        "title": "多次失败清数据/锁定",
        "severity": "medium",
        "manual": True,
        "tools": ["device_security_audit", "adb_shell"],
        "how": "连续输入错误密码/PIN，观察是否锁定、清空数据或延迟。",
        "recommendation": "服务端限制失败次数并实现渐进延迟/锁定。",
    },
    {
        "id": "2.6.3",
        "category": "2.6 会话",
        "title": "会话过期",
        "severity": "medium",
        "manual": True,
        "tools": ["traffic_security_audit", "adb_shell"],
        "how": "等待 token 过期或修改系统时间，确认旧 token 是否仍可用。",
        "recommendation": "设置短生命周期 token 与 refresh token，服务端校验过期。",
    },
    {
        "id": "2.7.1",
        "category": "2.7 开发规范",
        "title": "debuggable 未关闭",
        "severity": "high",
        "manual": False,
        "tools": ["apk_security_audit", "device_security_audit"],
        "how": "检查 manifest/运行时 pkgFlags 是否包含 DEBUGGABLE。",
        "recommendation": "release 构建设置 android:debuggable=false。",
    },
    {
        "id": "2.7.2",
        "category": "2.7 开发规范",
        "title": "allowBackup 未关闭",
        "severity": "high",
        "manual": False,
        "tools": ["apk_security_audit", "device_security_audit"],
        "how": "检查 manifest allowBackup 与备份规则，尝试 adb backup（授权环境）。",
        "recommendation": "release 设置 allowBackup=false，或配置严格 backup rules。",
    },
    {
        "id": "2.7.3",
        "category": "2.7 开发规范",
        "title": "URL 硬编码",
        "severity": "low",
        "manual": False,
        "tools": ["source_security_audit", "analysis_findings"],
        "how": "搜索源码中的 http(s) URL，检查是否包含测试/内网地址。",
        "recommendation": "域名集中配置，区分环境，避免测试地址进入生产包。",
    },
    {
        "id": "2.7.4",
        "category": "2.7 开发规范",
        "title": "测试信息残留",
        "severity": "medium",
        "manual": False,
        "tools": ["apk_security_audit", "source_security_audit"],
        "how": "检查 testOnly、测试账号、调试日志、注释中的内部信息。",
        "recommendation": "发布构建移除测试开关、测试账号和调试日志。",
    },
    {
        "id": "2.7.5",
        "category": "2.7 开发规范",
        "title": "Native 栈保护",
        "severity": "medium",
        "manual": False,
        "tools": ["apk_security_audit"],
        "how": "检查 .so 是否包含 __stack_chk_fail/__stack_chk_guard。",
        "recommendation": "编译时启用 -fstack-protector-strong 与 RELRO/PIE。",
    },
    {
        "id": "2.7.6",
        "category": "2.7 开发规范",
        "title": "Janus 签名校验",
        "severity": "high",
        "manual": False,
        "tools": ["apk_security_audit"],
        "how": "检查是否存在 V1 签名且无 V2/V3，且 minSdk<=27。",
        "recommendation": "同时使用 V2/V3 签名，targetSdk 跟上系统版本。",
    },
    {
        "id": "2.8.1",
        "category": "2.8 组件",
        "title": "Activity 导出与越权",
        "severity": "high",
        "manual": False,
        "tools": ["apk_security_audit", "adb_shell"],
        "how": "枚举 exported Activity，检查是否无权限保护；授权环境用 am start 验证。",
        "recommendation": "非必要不导出，导出组件加 signature 权限并校验调用方。",
    },
    {
        "id": "2.8.2",
        "category": "2.8 组件",
        "title": "Service 导出与越权",
        "severity": "high",
        "manual": False,
        "tools": ["apk_security_audit", "adb_shell"],
        "how": "枚举 exported Service，检查 permission；授权环境用 am startservice 验证。",
        "recommendation": "非必要不导出，使用 signature 权限或绑定校验。",
    },
    {
        "id": "2.8.3",
        "category": "2.8 组件",
        "title": "Receiver 导出与越权",
        "severity": "high",
        "manual": False,
        "tools": ["apk_security_audit", "adb_shell"],
        "how": "枚举 exported Receiver，检查 permission；授权环境发送伪造广播。",
        "recommendation": "使用应用内 action/签名权限，校验广播来源。",
    },
    {
        "id": "2.8.4",
        "category": "2.8 组件",
        "title": "Provider 导出与越权",
        "severity": "high",
        "manual": False,
        "tools": ["apk_security_audit", "adb_shell"],
        "how": "枚举 exported Provider，检查 read/write permission 与 URI 路径。",
        "recommendation": "使用 FileProvider 与 signature 权限，限制可访问路径。",
    },
    {
        "id": "2.9.1",
        "category": "2.9 敏感信息",
        "title": "数据文件权限",
        "severity": "high",
        "manual": False,
        "tools": ["device_security_audit"],
        "how": "检查 /data/data/<pkg> 及子目录/文件是否 group/other 可读写。",
        "recommendation": "私有数据使用 MODE_PRIVATE，目录权限 700。",
    },
    {
        "id": "2.9.2",
        "category": "2.9 敏感信息",
        "title": "数据文件内容",
        "severity": "high",
        "manual": False,
        "tools": ["device_security_audit"],
        "how": "grep shared_prefs/databases/files 中的 password/token/手机号/身份证。",
        "recommendation": "敏感数据加密存储，避免明文日志与缓存。",
    },
    {
        "id": "2.9.3",
        "category": "2.9 敏感信息",
        "title": "logcat 敏感信息",
        "severity": "medium",
        "manual": False,
        "tools": ["device_security_audit", "logcat_start", "logcat_poll"],
        "how": "运行应用并抓取 logcat，搜索密码、token、手机号、身份证、URL。",
        "recommendation": "release 关闭调试日志，敏感字段脱敏。",
    },
    {
        "id": "2.10.1",
        "category": "2.10 增强",
        "title": "第三方 SDK 风险",
        "severity": "medium",
        "manual": True,
        "tools": ["apk_security_audit", "source_security_audit"],
        "how": "识别百度 WormHole 等 SDK；检查 40310/6259/7777 本地端口与组件。",
        "recommendation": "升级到无漏洞版本，移除不必要的 SDK 和本地服务。",
    },
    {
        "id": "2.10.2",
        "category": "2.10 增强",
        "title": "数据完整性与重放",
        "severity": "high",
        "manual": True,
        "tools": ["traffic_security_audit", "proxy_start", "crypto_analyze"],
        "how": "抓包修改参数重放；检查 sign/hash/nonce/timestamp 是否被服务端校验。",
        "recommendation": "服务端校验签名、时间戳与 nonce，关键操作防重放。",
    },
]

CHECK_INDEX = {item["id"]: item for item in CHECKS}


def finding(check: str, severity: str, title: str, evidence: str, source: str = "", recommendation: str = "") -> Dict[str, Any]:
    item = CHECK_INDEX.get(check, {})
    return {
        "check": check,
        "category": item.get("category", ""),
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "source": source,
        "recommendation": recommendation or str(item.get("recommendation", "")),
    }


def _set_coverage(coverage: Dict[str, Dict[str, Any]], check: str, status: str, evidence: str = "", source: str = "") -> None:
    current = coverage.get(check)
    if current is None:
        coverage[check] = {
            "check": check,
            "status": status,
            "evidence": [evidence] if evidence else [],
            "source": [source] if source else [],
        }
        return
    current_status = str(current.get("status", "not_tested"))
    incoming_rank = STATUS_ORDER.get(status, 0)
    current_rank = STATUS_ORDER.get(current_status, 0)
    if incoming_rank > current_rank:
        coverage[check] = {
            "check": check,
            "status": status,
            "evidence": [evidence] if evidence else [],
            "source": [source] if source else [],
        }
    elif incoming_rank == current_rank:
        if evidence and evidence not in current["evidence"]:
            current["evidence"].append(evidence)
        if source and source not in current["source"]:
            current["source"].append(source)


def _add_finding(findings: List[Dict[str, Any]], item: Dict[str, Any]) -> None:
    key = (item.get("check"), item.get("title"), item.get("evidence"))
    for existing in findings:
        if (existing.get("check"), existing.get("title"), existing.get("evidence")) == key:
            return
    findings.append(item)


def _bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no"}:
        return False
    return default


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return default


def _sev_rank(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 9)


def summarize_findings(findings: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        key = str(item.get("severity", "info"))
        counts[key] = counts.get(key, 0) + 1
    counts["total"] = len(findings)
    return counts


# ── Binary AndroidManifest.xml parser ────────────────────────────────


class AxmlError(ValueError):
    pass


class Element:
    __slots__ = ("tag", "attrs", "children", "line", "text")

    def __init__(self, tag: str, attrs: Optional[Dict[str, str]] = None, line: int = 0):
        self.tag = tag
        self.attrs = attrs or {}
        self.children: List["Element"] = []
        self.line = line
        self.text = ""

    def find(self, tag: str) -> Optional["Element"]:
        for child in self.children:
            if child.tag == tag:
                return child
        return None

    def findall(self, tag: str) -> List["Element"]:
        return [child for child in self.children if child.tag == tag]

    def iter(self, tag: Optional[str] = None) -> Iterable["Element"]:
        if tag is None or self.tag == tag:
            yield self
        for child in self.children:
            yield from child.iter(tag)

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        if name in self.attrs:
            return self.attrs[name]
        return self.attrs.get("android:" + name, default)

    def __repr__(self) -> str:
        return f"<{self.tag} {self.attrs}>"


def _read_len8(data: bytes, pos: int) -> Tuple[int, int]:
    value = data[pos]
    pos += 1
    if value & 0x80:
        value = ((value & 0x7F) << 8) | data[pos]
        pos += 1
    return value, pos


def _read_len16(data: bytes, pos: int) -> Tuple[int, int]:
    value = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if value & 0x8000:
        value = ((value & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
        pos += 2
    return value, pos


def _parse_string_pool(data: bytes, start: int, header_size: int, chunk_size: int) -> List[str]:
    if chunk_size < 28:
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, start + 8)
    offsets_at = start + header_size
    base = start + strings_start
    end = min(len(data), start + chunk_size)
    utf8 = bool(flags & 0x100)
    strings: List[str] = []
    for index in range(string_count):
        offset_pos = offsets_at + index * 4
        if offset_pos + 4 > end:
            break
        offset = struct.unpack_from("<I", data, offset_pos)[0]
        pos = base + offset
        try:
            if utf8:
                _u16, pos = _read_len8(data, pos)
                length, pos = _read_len8(data, pos)
                raw = data[pos : pos + length]
                strings.append(raw.decode("utf-8", errors="replace"))
            else:
                length, pos = _read_len16(data, pos)
                raw = data[pos : pos + length * 2]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except (IndexError, struct.error):
            strings.append("")
    return strings


def _typed_value(strings: Sequence[str], data_type: int, raw: int) -> str:
    if data_type == 0x03:
        return strings[raw] if 0 <= raw < len(strings) else ""
    if data_type == 0x12:
        return "true" if raw != 0 else "false"
    if data_type == 0x10:
        return str(struct.unpack("<i", struct.pack("<I", raw))[0])
    if data_type == 0x11:
        return hex(raw)
    if data_type == 0x01:
        return f"@0x{raw:08x}"
    if data_type == 0x00:
        return ""
    return str(raw)


def parse_axml(data: bytes) -> Element:
    if len(data) < 8:
        raise AxmlError("AndroidManifest.xml 太短")
    chunk_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != 0x0003:
        raise AxmlError(f"不是二进制 XML: type=0x{chunk_type:04x}")
    limit = min(len(data), total_size or len(data))
    strings: List[str] = []
    root = Element("__root__")
    stack: List[Element] = [root]
    pos = header_size if header_size >= 8 else 8
    while pos + 8 <= limit:
        ctype, chsize, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > limit:
            break
        if ctype == 0x0001:
            strings = _parse_string_pool(data, pos, chsize, csize)
        elif ctype == 0x0102:
            if pos + 36 > limit:
                break
            line = struct.unpack_from("<I", data, pos + 8)[0]
            ns_idx, name_idx = struct.unpack_from("<II", data, pos + 16)
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + 24)
            tag = strings[name_idx] if name_idx < len(strings) else ""
            attrs: Dict[str, str] = {}
            attr_base = pos + 16 + attr_start
            for index in range(attr_count):
                item = attr_base + index * max(attr_size, 20)
                if item + 20 > limit:
                    break
                ans, aname, araw = struct.unpack_from("<III", data, item)
                _size, _res0, dtype = struct.unpack_from("<HBB", data, item + 12)
                adata = struct.unpack_from("<I", data, item + 16)[0]
                key = strings[aname] if aname < len(strings) else f"attr_{aname}"
                if ans < len(strings) and strings[ans] == ANDROID_NS:
                    key = "android:" + key
                if araw != 0xFFFFFFFF and araw < len(strings):
                    value = strings[araw]
                else:
                    value = _typed_value(strings, dtype, adata)
                if key:
                    attrs[key] = value
            element = Element(tag, attrs, line)
            if stack:
                stack[-1].children.append(element)
            stack.append(element)
        elif ctype == 0x0103:
            if len(stack) > 1:
                stack.pop()
        elif ctype == 0x0104 and pos + 20 <= limit:
            data_idx = struct.unpack_from("<I", data, pos + 16)[0]
            if stack and data_idx < len(strings):
                stack[-1].text = strings[data_idx]
        pos += csize
    return root


def _from_etree(node: Any) -> Element:
    tag = str(node.tag).split("}")[-1]
    attrs: Dict[str, str] = {}
    for key, value in node.attrib.items():
        if isinstance(key, str) and key.startswith("{"):
            uri, name = key[1:].split("}", 1)
            attrs[("android:" if uri == ANDROID_NS else "") + name] = str(value)
        else:
            attrs[str(key)] = str(value)
    element = Element(tag, attrs)
    element.text = str(getattr(node, "text", "") or "").strip()
    for child in list(node):
        element.children.append(_from_etree(child))
    return element


def parse_manifest_document(data: bytes) -> Element:
    stripped = data.lstrip()
    if stripped.startswith(b"<"):
        import xml.etree.ElementTree as ET

        return _from_etree(ET.fromstring(data))
    return parse_axml(data)


# ── Manifest model ───────────────────────────────────────────────────


def _full_name(package: str, name: str) -> str:
    name = (name or "").strip()
    if not name:
        return ""
    if name.startswith("."):
        return package + name
    if "." not in name and package:
        return package + "." + name
    return name


def _intent_filter(element: Element) -> Dict[str, Any]:
    actions = [str(item.get("name", "")) for item in element.findall("action") if item.get("name")]
    categories = [str(item.get("name", "")) for item in element.findall("category") if item.get("name")]
    data = []
    for item in element.findall("data"):
        entry = {
            key: item.get("android:" + key) or item.get(key)
            for key in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType")
        }
        data.append({key: value for key, value in entry.items() if value})
    return {"actions": actions, "categories": categories, "data": data, "priority": _int(element.get("priority", "0"))}


def parse_manifest(root: Element) -> Dict[str, Any]:
    manifest = root.find("manifest") or root
    package = str(manifest.get("package", "") or "")
    min_sdk = 1
    target_sdk = 1
    uses_sdk = manifest.find("uses-sdk")
    if uses_sdk is not None:
        min_sdk = _int(uses_sdk.get("minSdkVersion", "1"), 1)
        target_sdk = _int(uses_sdk.get("targetSdkVersion", str(min_sdk)), min_sdk)
    application = manifest.find("application")
    app_attrs: Dict[str, str] = dict(application.attrs) if application is not None else {}
    app: Dict[str, Any] = {
        "name": str(app_attrs.get("android:name", "")),
        "debuggable": _bool(app_attrs.get("android:debuggable"), False),
        "allow_backup": _bool(app_attrs.get("android:allowBackup"), True),
        "test_only": _bool(app_attrs.get("android:testOnly"), False),
        "uses_cleartext_traffic": _bool(app_attrs.get("android:usesCleartextTraffic"), target_sdk < 28),
        "cleartext_declared": "android:usesCleartextTraffic" in app_attrs,
        "network_security_config": str(app_attrs.get("android:networkSecurityConfig", "")),
        "full_backup_content": str(app_attrs.get("android:fullBackupContent", "")),
        "data_extraction_rules": str(app_attrs.get("android:dataExtractionRules", "")),
        "extract_native_libs": _bool(app_attrs.get("android:extractNativeLibs"), True),
        "shared_user_id": str(manifest.get("android:sharedUserId", "")),
        "permission": str(app_attrs.get("android:permission", "")),
    }
    components: List[Dict[str, Any]] = []
    if application is not None:
        for child in application.children:
            if child.tag not in {"activity", "activity-alias", "service", "receiver", "provider"}:
                continue
            name = str(child.get("name", "") or "")
            full = _full_name(package, name)
            filters = [_intent_filter(item) for item in child.findall("intent-filter")]
            declared = "android:exported" in child.attrs
            if declared:
                exported = _bool(child.get("android:exported"), False)
            elif child.tag == "provider":
                exported = min_sdk < 17
            else:
                exported = bool(filters)
            components.append(
                {
                    "type": child.tag,
                    "name": full,
                    "short_name": name,
                    "exported": exported,
                    "exported_declared": declared,
                    "exported_required": target_sdk >= 31 and bool(filters) and not declared,
                    "enabled": _bool(child.get("enabled"), True),
                    "permission": str(child.get("permission", "") or ""),
                    "read_permission": str(child.get("readPermission", "") or ""),
                    "write_permission": str(child.get("writePermission", "") or ""),
                    "authorities": str(child.get("authorities", "") or ""),
                    "grant_uri_permissions": _bool(child.get("grantUriPermissions"), False),
                    "target_activity": str(child.get("targetActivity", "") or ""),
                    "intent_filters": filters,
                }
            )
    permissions = []
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for child in manifest.findall(tag):
            name = str(child.get("name", "") or "")
            if name and name not in permissions:
                permissions.append(name)
    declared_permissions = []
    for child in manifest.findall("permission"):
        declared_permissions.append(
            {
                "name": str(child.get("name", "") or ""),
                "protection_level": str(child.get("protectionLevel", "") or ""),
            }
        )
    features = [str(item.get("name", "")) for item in manifest.findall("uses-feature") if item.get("name")]
    return {
        "package": package,
        "version_name": str(manifest.get("versionName", "") or ""),
        "version_code": str(manifest.get("versionCode", "") or ""),
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "application": app,
        "components": components,
        "permissions": permissions,
        "declared_permissions": declared_permissions,
        "features": features,
        "root": manifest,
    }


def _public_manifest(model: Dict[str, Any]) -> Dict[str, Any]:
    result = dict(model)
    result.pop("root", None)
    return result


# ── APK inspection ───────────────────────────────────────────────────


def resolve_apk_files(path: str) -> List[str]:
    target = os.path.abspath(os.path.expanduser(str(path or "").strip()))
    if not target:
        return []
    if os.path.isdir(target):
        return [
            os.path.join(target, name)
            for name in sorted(os.listdir(target))
            if name.lower().endswith(".apk")
        ]
    if os.path.isfile(target) and target.lower().endswith(".apk"):
        return [target]
    return []


def _base_apk(files: Sequence[str]) -> str:
    for path in files:
        if os.path.basename(path).lower() == "base.apk":
            return path
    return files[0] if files else ""


def _read_manifest(zf: zipfile.ZipFile) -> Optional[Element]:
    try:
        data = zf.read("AndroidManifest.xml")
    except KeyError:
        return None
    return parse_manifest_document(data)


def apk_signature_info(apk_path: str) -> Dict[str, Any]:
    """Detect V1/V2/V3 signature schemes without verifying certificates."""
    result: Dict[str, Any] = {
        "v1": False,
        "v2": False,
        "v3": False,
        "v3_1": False,
        "v1_cert_files": [],
        "apk_signing_block": False,
        "warnings": [],
    }
    try:
        with zipfile.ZipFile(apk_path) as zf:
            names = zf.namelist()
            result["v1_cert_files"] = sorted(
                name
                for name in names
                if name.upper().startswith("META-INF/")
                and name.upper().endswith((".RSA", ".DSA", ".EC"))
            )
            result["v1"] = bool(result["v1_cert_files"])
    except (OSError, zipfile.BadZipFile) as exc:
        result["warnings"].append(f"无法读取 APK: {exc}")
        return result
    try:
        with open(apk_path, "rb") as handle:
            size = os.path.getsize(apk_path)
            handle.seek(max(0, size - 65557))
            tail = handle.read()
        eocd = tail.rfind(b"PK\x05\x06")
        if eocd < 0:
            result["warnings"].append("未找到 ZIP EOCD")
            return result
        absolute_eocd = size - len(tail) + eocd
        cd_offset = struct.unpack_from("<I", tail, eocd + 16)[0]
        if cd_offset < 32 or cd_offset + 22 > size:
            return result
        with open(apk_path, "rb") as handle:
            handle.seek(cd_offset - 24)
            header = handle.read(24)
        if len(header) < 24:
            return result
        block_size = struct.unpack_from("<Q", header, 0)[0]
        magic = header[16:24]
        if magic != b"APK Sig Block 42" or block_size < 24:
            return result
        result["apk_signing_block"] = True
        pairs_start = cd_offset - block_size - 8
        pairs_end = cd_offset - 24
        if pairs_start < 0 or pairs_start >= pairs_end:
            return result
        with open(apk_path, "rb") as handle:
            handle.seek(pairs_start)
            pairs = handle.read(min(pairs_end - pairs_start, 16 * 1024 * 1024))
        pos = 8
        while pos + 12 <= len(pairs):
            pair_size = struct.unpack_from("<Q", pairs, pos)[0]
            pair_id = struct.unpack_from("<I", pairs, pos + 8)[0]
            if pair_size < 4 or pos + 8 + pair_size > len(pairs):
                break
            if pair_id == 0x7109871A:
                result["v2"] = True
            elif pair_id == 0xF05368C0:
                result["v3"] = True
            elif pair_id == 0x1B93AD61:
                result["v3_1"] = True
            pos += 8 + pair_size
    except (OSError, struct.error) as exc:
        result["warnings"].append(f"签名块解析失败: {exc}")
    return result


def _network_configs(zf: zipfile.ZipFile) -> List[Dict[str, Any]]:
    configs: List[Dict[str, Any]] = []
    for name in zf.namelist():
        lowered = name.lower()
        if not lowered.startswith("res/xml/") or not lowered.endswith(".xml"):
            continue
        try:
            data = zf.read(name)
            root = parse_manifest_document(data)
        except Exception:
            continue
        if root.tag != "network-security-config":
            continue
        base = root.find("base-config")
        base_cleartext = base.get("cleartextTrafficPermitted") if base is not None else None
        domains: List[Dict[str, Any]] = []
        for domain in root.findall("domain-config"):
            domains.append(
                {
                    "domains": [str(item.text or item.get("name", "")) for item in domain.findall("domain")],
                    "cleartext": _bool(domain.get("cleartextTrafficPermitted"), False),
                }
            )
        user_trust = any(
            str(item.get("src", "")).lower() == "user"
            for item in root.iter("certificates")
        )
        configs.append(
            {
                "file": name,
                "base_cleartext": None if base_cleartext is None else _bool(base_cleartext, False),
                "cleartext_allowed": (base_cleartext is not None and _bool(base_cleartext, False))
                or any(item["cleartext"] for item in domains),
                "domains": domains,
                "trust_user_certs": bool(user_trust),
                "has_pin_set": b"pin-set" in data,
            }
        )
    return configs


def _certificate_files(zf: zipfile.ZipFile) -> Dict[str, Any]:
    entries = []
    private = []
    for name in zf.namelist():
        lowered = name.lower()
        if not (
            lowered.startswith(("assets/", "res/raw/"))
            and lowered.endswith((".pem", ".cer", ".crt", ".p12", ".pfx", ".jks", ".bks", ".key"))
        ):
            continue
        info = zf.getinfo(name)
        if info.file_size > 2 * 1024 * 1024:
            continue
        try:
            data = zf.read(name)
        except (KeyError, OSError, RuntimeError):
            continue
        entry = {"path": name, "size": info.file_size, "private_key": False, "store": lowered.endswith((".p12", ".pfx", ".jks", ".bks", ".key"))}
        if b"PRIVATE KEY" in data:
            entry["private_key"] = True
            private.append(name)
        entries.append(entry)
    return {"files": entries, "private_key_files": private}


def _native_audit(zf: zipfile.ZipFile) -> Dict[str, Any]:
    """Inspect every lib/<abi>/*.so with the native ELF parser."""
    libs = []
    native_findings = []
    packer_markers = {
        "libjiagu", "libshell", "libprotect", "libexec", "libdexhelper", "libmobisec",
        "libnesec", "libtup", "libbaiduprotect", "libappguard", "libsecexe", "libsecmain",
    }
    packer_hits = set()
    for name in zf.namelist():
        lowered = name.lower()
        if not lowered.startswith("lib/") or not lowered.endswith(".so"):
            continue
        if any(marker in lowered for marker in packer_markers):
            packer_hits.add(os.path.basename(name))
        info = zf.getinfo(name)
        if info.file_size > MAX_NATIVE_BYTES:
            libs.append({"path": name, "size": info.file_size, "stack_protector": None, "skipped": True})
            continue
        try:
            data = zf.read(name)
        except (KeyError, OSError, RuntimeError):
            continue
        try:
            parsed = audit_elf_bytes(data, name)
        except Exception as exc:  # defensive: a malformed .so must not abort APK audit
            libs.append({
                "path": name,
                "size": info.file_size,
                "stack_protector": b"__stack_chk_fail" in data,
                "skipped": False,
                "errors": [str(exc)],
            })
            continue
        security = parsed.get("security") or {}
        libs.append(
            {
                "path": name,
                "size": info.file_size,
                "stack_protector": security.get("stack_canary"),
                "skipped": False,
                "sha256": parsed.get("sha256"),
                "arch": parsed.get("arch"),
                "bits": parsed.get("bits"),
                "security": security,
                "dynamic": parsed.get("dynamic"),
                "jni_exports": (parsed.get("symbols") or {}).get("jni_exports") or [],
                "imports": (parsed.get("symbols") or {}).get("import_count", 0),
                "exports": (parsed.get("symbols") or {}).get("export_count", 0),
                "strings": parsed.get("strings"),
                "findings": parsed.get("findings") or [],
                "errors": parsed.get("errors") or [],
            }
        )
        native_findings.extend(parsed.get("findings") or [])
    return {
        "libs": libs,
        "packer_hits": sorted(packer_hits),
        "findings": native_findings[:MAX_FINDINGS],
        "summary": {
            "libraries": len([item for item in libs if not item.get("skipped")]),
            "skipped": len([item for item in libs if item.get("skipped")]),
            "jni_exports": sum(len(item.get("jni_exports") or []) for item in libs),
            "findings": len(native_findings),
        },
    }


def _dex_packer_hints(zf: zipfile.ZipFile) -> List[str]:
    hints: List[str] = []
    names = zf.namelist()
    dexes = [zf.getinfo(name) for name in names if name.lower().endswith(".dex") and "/" not in name]
    assets_dex = [name for name in names if name.lower().startswith("assets/") and name.lower().endswith(".dex")]
    if assets_dex:
        hints.append(f"assets 目录包含 {len(assets_dex)} 个 DEX")
    main = next((item for item in dexes if item.filename.lower() == "classes.dex"), None)
    if main is not None and main.file_size < 64 * 1024 and any(item.file_size > 512 * 1024 for item in dexes):
        hints.append("classes.dex 异常小，可能存在壳/动态加载")
    for name in names:
        lowered = name.lower()
        if lowered.startswith("assets/") and any(
            token in lowered for token in ("shell", "jiagu", "protect", "packer", "packed", "dexhelper")
        ):
            hints.append(f"assets 加固特征: {name}")
            break
    return hints


def _sdk_hints(zf: zipfile.ZipFile) -> List[str]:
    tokens = {
        "百度": ("baidu", "wormhole", "bdgj"),
        "腾讯": ("tencent", "bugly", "mmkv"),
        "友盟": ("umeng", "com.umeng"),
        "极光": ("jpush", "cn.jpush"),
        "Firebase": ("firebase", "google-services"),
        "Facebook": ("facebook", "com.facebook"),
        "AppsFlyer": ("appsflyer",),
        "Adjust": ("adjust",),
    }
    haystack = " ".join(zf.namelist()).lower()
    return [name for name, markers in tokens.items() if any(marker in haystack for marker in markers)]


def audit_apk(apk_files: Sequence[str]) -> Dict[str, Any]:
    files = [os.path.abspath(path) for path in apk_files if os.path.isfile(path)]
    if not files:
        raise ValueError("没有可审计的 APK 文件")
    base = _base_apk(files)
    findings: List[Dict[str, Any]] = []
    coverage: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []
    manifests: List[Dict[str, Any]] = []
    network_configs: List[Dict[str, Any]] = []
    certs: Dict[str, Any] = {"files": [], "private_key_files": []}
    native: Dict[str, Any] = {"libs": [], "packer_hits": [], "findings": [], "summary": {}}
    dex_hints: List[str] = []
    sdk_hints: List[str] = []
    signature = apk_signature_info(base)
    try:
        with zipfile.ZipFile(base) as zf:
            network_configs = _network_configs(zf)
            certs = _certificate_files(zf)
            native = _native_audit(zf)
            dex_hints = _dex_packer_hints(zf)
            sdk_hints = _sdk_hints(zf)
    except (OSError, zipfile.BadZipFile) as exc:
        errors.append(f"读取 base APK 失败: {exc}")
    for path in files[1:]:
        try:
            with zipfile.ZipFile(path) as zf:
                extra_native = _native_audit(zf)
        except (OSError, zipfile.BadZipFile):
            continue
        native["libs"].extend(extra_native.get("libs") or [])
        native["packer_hits"] = sorted(set(native.get("packer_hits") or []) | set(extra_native.get("packer_hits") or []))
        native["findings"].extend(extra_native.get("findings") or [])
        native["findings"] = native["findings"][:MAX_FINDINGS]
        native["summary"] = {
            "libraries": len([item for item in native["libs"] if not item.get("skipped")]),
            "skipped": len([item for item in native["libs"] if item.get("skipped")]),
            "jni_exports": sum(len(item.get("jni_exports") or []) for item in native["libs"]),
            "findings": len(native["findings"]),
        }
    for path in files:
        try:
            with zipfile.ZipFile(path) as zf:
                root = _read_manifest(zf)
            if root is None:
                errors.append(f"{os.path.basename(path)} 缺少 AndroidManifest.xml")
                continue
            model = parse_manifest(root)
            manifests.append(model)
        except Exception as exc:
            errors.append(f"{os.path.basename(path)} manifest 解析失败: {exc}")
    if not manifests:
        raise ValueError("无法解析任何 AndroidManifest.xml")
    merged = manifests[0]
    if len(manifests) > 1:
        names = {item["name"] for item in merged["components"]}
        for extra in manifests[1:]:
            for component in extra["components"]:
                if component["name"] not in names:
                    merged["components"].append(component)
                    names.add(component["name"])
            for permission in extra["permissions"]:
                if permission not in merged["permissions"]:
                    merged["permissions"].append(permission)
    package = merged["package"] or os.path.splitext(os.path.basename(base))[0]
    app = merged["application"]
    min_sdk = int(merged["min_sdk"])
    target_sdk = int(merged["target_sdk"])

    if app["debuggable"]:
        _add_finding(findings, finding("2.7.1", "high", "应用可调试", "android:debuggable=true", "manifest"))
        _set_coverage(coverage, "2.7.1", "fail", "android:debuggable=true", "apk")
    else:
        _set_coverage(coverage, "2.7.1", "pass", "android:debuggable=false", "apk")
    if app["allow_backup"]:
        _add_finding(findings, finding("2.7.2", "high", "允许应用备份", "android:allowBackup=true", "manifest"))
        _set_coverage(coverage, "2.7.2", "fail", "android:allowBackup=true", "apk")
    else:
        _set_coverage(coverage, "2.7.2", "pass", "android:allowBackup=false", "apk")
    if app["test_only"]:
        _add_finding(findings, finding("2.7.4", "medium", "testOnly 标记残留", "android:testOnly=true", "manifest"))
        _set_coverage(coverage, "2.7.4", "fail", "android:testOnly=true", "apk")
    if app["shared_user_id"]:
        _add_finding(
            findings,
            finding("2.7.4", "high", "使用 sharedUserId", f"android:sharedUserId={app['shared_user_id']}", "manifest"),
        )
    if app["uses_cleartext_traffic"]:
        _add_finding(
            findings,
            finding(
                "2.5.3",
                "high",
                "允许明文 HTTP",
                "usesCleartextTraffic 生效为 true"
                + ("" if app["cleartext_declared"] else f"（targetSdk={target_sdk} 的默认值）"),
                "manifest",
            ),
        )
        _set_coverage(coverage, "2.5.3", "fail", "cleartext=true", "apk")
    else:
        _set_coverage(coverage, "2.5.3", "pass", "cleartext=false", "apk")
    if network_configs:
        if any(item["cleartext_allowed"] for item in network_configs):
            _add_finding(
                findings,
                finding(
                    "2.5.3",
                    "high",
                    "networkSecurityConfig 允许明文",
                    ", ".join(item["file"] for item in network_configs if item["cleartext_allowed"]),
                    "network-security-config",
                ),
            )
            _set_coverage(coverage, "2.5.3", "fail", "networkSecurityConfig cleartext=true", "apk")
        if any(item["trust_user_certs"] for item in network_configs):
            _add_finding(
                findings,
                finding("2.5.2", "medium", "信任用户安装的 CA", "networkSecurityConfig 包含 user trust-anchors", "network-security-config"),
            )
            _set_coverage(coverage, "2.5.2", "manual", "user trust anchors", "apk")
    if not app["network_security_config"] and target_sdk >= 28:
        _set_coverage(coverage, "2.5.3", "pass", "targetSdk>=28 且无 networkSecurityConfig", "apk")

    exported_unprotected: Dict[str, List[str]] = {}
    exported_with_permission: Dict[str, List[str]] = {}
    provider_authorities: List[str] = []
    missing_exported: Dict[str, List[str]] = {}
    for component in merged["components"]:
        if not component["enabled"] or not component["exported"]:
            continue
        ctype = component["type"]
        check = {
            "activity": "2.8.1",
            "activity-alias": "2.8.1",
            "service": "2.8.2",
            "receiver": "2.8.3",
            "provider": "2.8.4",
        }[ctype]
        permission = component["permission"] or component["read_permission"] or component["write_permission"]
        evidence = f"{ctype} {component['name']}"
        if permission:
            evidence += f"，permission={permission}"
            exported_with_permission.setdefault(check, []).append(evidence)
        else:
            exported_unprotected.setdefault(check, []).append(evidence)
        if ctype == "provider" and component["authorities"]:
            provider_authorities.append(f"{component['name']} authorities={component['authorities']}")
        if component["exported_required"]:
            missing_exported.setdefault(check, []).append(evidence)
    for check, items in exported_unprotected.items():
        shown = items[:25]
        suffix = f" 等 {len(items)} 个" if len(items) > len(shown) else ""
        _add_finding(
            findings,
            finding(
                check,
                "high",
                "导出组件无权限保护",
                f"{len(items)} 个: " + "; ".join(shown) + suffix,
                "manifest",
                "为导出组件添加 signature 权限，或确认其只接收无害 Intent/Uri。",
            ),
        )
        _set_coverage(coverage, check, "fail", f"{len(items)} 个无权限导出组件", "apk")
    for check, items in exported_with_permission.items():
        if check not in coverage:
            _set_coverage(coverage, check, "manual", f"{len(items)} 个带权限导出组件，需验证权限强度", "apk")
    if provider_authorities:
        _add_finding(
            findings,
            finding(
                "2.4.3",
                "medium",
                "导出 Provider 的 authorities 可访问",
                "; ".join(provider_authorities[:20]),
                "manifest",
                "确认 Provider 的 read/writePermission 与 pathPermission；测试目录遍历与 SQL 注入。",
            ),
        )
        _set_coverage(coverage, "2.4.3", "manual", f"{len(provider_authorities)} 个 Provider", "apk")
    for check, items in missing_exported.items():
        _add_finding(
            findings,
            finding(
                check,
                "medium",
                "targetSdk>=31 组件缺少显式 android:exported",
                "; ".join(items[:20]),
                "manifest",
            ),
        )
    for ctype, check in (("activity", "2.8.1"), ("service", "2.8.2"), ("receiver", "2.8.3"), ("provider", "2.8.4")):
        if check not in coverage:
            _set_coverage(coverage, check, "pass", f"没有导出的 {ctype}", "apk")

    if signature["v1"] and not (signature["v2"] or signature["v3"]):
        if min_sdk <= 27:
            _add_finding(
                findings,
                finding("2.7.6", "high", "仅 V1 签名，存在 Janus 风险", f"minSdk={min_sdk}，仅 V1", "signature"),
            )
            _set_coverage(coverage, "2.7.6", "fail", "V1-only + minSdk<=27", "apk")
        else:
            _set_coverage(coverage, "2.7.6", "manual", "V1-only，minSdk>27", "apk")
    elif signature["v2"] or signature["v3"]:
        _set_coverage(coverage, "2.7.6", "pass", "存在 V2/V3 签名", "apk")
    elif not signature["v1"]:
        _add_finding(findings, finding("2.7.6", "high", "未发现 APK 签名", "无 V1/V2/V3 签名", "signature"))
        _set_coverage(coverage, "2.7.6", "fail", "unsigned", "apk")

    native_libs = [item for item in native["libs"] if not item.get("skipped")]
    missing_stack = [item["path"] for item in native_libs if item.get("stack_protector") is False]
    if missing_stack:
        _add_finding(
            findings,
            finding("2.7.5", "medium", "Native 库缺少栈保护", ", ".join(missing_stack[:8]), "native"),
        )
        _set_coverage(coverage, "2.7.5", "fail", f"{len(missing_stack)} 个 .so 无栈保护", "apk")
    elif native_libs:
        _set_coverage(coverage, "2.7.5", "pass", f"{len(native_libs)} 个 .so 含栈保护标记", "apk")
    else:
        _set_coverage(coverage, "2.7.5", "manual", "没有可检查的 .so", "apk")

    if native["packer_hits"] or dex_hints:
        evidence = ", ".join(native["packer_hits"] + dex_hints)
        _add_finding(findings, finding("2.1.3", "info", "发现加固/壳特征", evidence, "apk"))
        _set_coverage(coverage, "2.1.3", "manual", evidence, "apk")
    if certs["private_key_files"]:
        _add_finding(
            findings,
            finding("2.5.5", "high", "APK 包含私钥/密钥库", ", ".join(certs["private_key_files"]), "assets"),
        )
        _set_coverage(coverage, "2.5.5", "fail", ", ".join(certs["private_key_files"]), "apk")
    elif certs["files"]:
        _add_finding(
            findings,
            finding("2.5.5", "info", "APK 包含证书文件", ", ".join(item["path"] for item in certs["files"][:8]), "assets"),
        )
        _set_coverage(coverage, "2.5.5", "manual", "存在证书文件，需确认是否含私钥", "apk")
    else:
        _set_coverage(coverage, "2.5.5", "pass", "未发现证书/私钥文件", "apk")

    if sdk_hints:
        _add_finding(findings, finding("2.10.1", "info", "识别到第三方 SDK", ", ".join(sdk_hints), "apk"))
        _set_coverage(coverage, "2.10.1", "manual", ", ".join(sdk_hints), "apk")

    for check in ("2.1.1", "2.1.2", "2.1.4", "2.1.5", "2.1.6", "2.1.7", "2.2.1", "2.2.2", "2.2.3", "2.3.1", "2.3.2"):
        _set_coverage(coverage, check, "manual", "需要设备/源码/动态验证", "apk")

    findings.sort(key=lambda item: (_sev_rank(str(item.get("severity"))), item.get("check", ""), item.get("title", "")))
    return {
        "ok": True,
        "package": package,
        "apk_files": files,
        "base_apk": base,
        "manifest": _public_manifest(merged),
        "signature": signature,
        "network_security_configs": network_configs,
        "certificates": certs,
        "native": native,
        "packer": {"hints": dex_hints + native["packer_hits"], "assets_dex": dex_hints},
        "sdk_hints": sdk_hints,
        "findings": findings,
        "coverage": coverage,
        "summary": summarize_findings(findings),
        "errors": errors,
        "limitations": [
            "未验证签名证书链与 APK 完整性，只识别 V1/V2/V3 方案。",
            "manifest 解析为静态结果；动态加载/插件组件可能不在 base manifest 中。",
        ],
    }


def audit_apk_path(path: str) -> Dict[str, Any]:
    files = resolve_apk_files(path)
    if not files:
        raise ValueError(f"APK 路径不存在或没有 .apk: {path}")
    return audit_apk(files)


# ── Decompiled source audit ──────────────────────────────────────────


SOURCE_RULES: List[Dict[str, Any]] = [
    {
        "check": "2.3.1",
        "severity": "high",
        "title": "硬编码对称密钥",
        "regex": re.compile(r'new\s+SecretKeySpec\s*\(\s*"([^"]{4,})"'),
        "recommendation": "密钥放入 Android Keystore 或由服务端下发，禁止硬编码。",
    },
    {
        "check": "2.3.1",
        "severity": "high",
        "title": "硬编码 IV",
        "regex": re.compile(r'new\s+IvParameterSpec\s*\(\s*"([^"]{4,})"'),
        "recommendation": "每次加密使用随机 IV，并与密文一起传输。",
    },
    {
        "check": "2.3.2",
        "severity": "high",
        "title": "AES ECB 模式",
        # Explicit ".../ECB/..." plus bare block-cipher names, which default to ECB.
        "regex": re.compile(
            r'Cipher\.getInstance\s*\(\s*"(?:[^"]*?/ECB(?:/|")|(?:AES|DES|DESede|Blowfish)")'
        ),
        "recommendation": "使用 AES-GCM 或 AES-CBC + 随机 IV，禁止 ECB；不写模式的 AES 默认就是 ECB。",
    },
    {
        "check": "2.3.2",
        "severity": "medium",
        "title": "DES/3DES 算法",
        "regex": re.compile(r'Cipher\.getInstance\s*\(\s*"(?:DES|DESede|PBEWithMD5AndDES)[/"]'),
        "recommendation": "迁移到 AES-GCM，DES/3DES 已不安全。",
    },
    {
        "check": "2.5.1",
        "severity": "high",
        "title": "信任所有主机名",
        "regex": re.compile(
            r'(?i)(ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|NoopHostnameVerifier|setHostnameVerifier\s*\(\s*new\s+HostnameVerifier)'
        ),
        "recommendation": "使用系统默认主机名校验，禁止 verify 恒返回 true。",
    },
    {
        "check": "2.5.2",
        "severity": "high",
        "title": "自定义/空 X509TrustManager",
        "regex": re.compile(
            r'(?i)(implements\s+X509TrustManager|new\s+X509TrustManager|checkServerTrusted\s*\([^)]*\)\s*\{\s*\})'
        ),
        "recommendation": "使用系统 TrustManager；如做 pinning，不要跳过证书链校验。",
    },
    {
        "check": "2.5.4",
        "severity": "high",
        "title": "WebView 忽略 SSL 错误",
        "regex": re.compile(r'onReceivedSslError[\s\S]{0,400}?\.proceed\s*\(', re.S),
        "multiline": True,
        "recommendation": "SSL 错误时调用 cancel，不要继续加载。",
    },
    {
        "check": "2.5.4",
        "severity": "high",
        "title": "WebView 暴露 JS 接口",
        "regex": re.compile(r'addJavascriptInterface\s*\('),
        "recommendation": "移除不必要的 JS 接口；必须使用时限制可加载域名并校验输入。",
    },
    {
        "check": "2.5.3",
        "severity": "medium",
        "title": "源码硬编码 HTTP URL",
        "regex": re.compile(r'http://[^\s"\'<>]+'),
        "skip": re.compile(
            r'(?i)(schemas\.android\.com|www\.w3\.org|ns\.adobe\.com|xml\.org|localhost|127\.0\.0\.1|0\.0\.0\.0|example\.com)'
        ),
        "recommendation": "全站 HTTPS，移除生产包中的 HTTP 地址。",
    },
    {
        "check": "2.7.3",
        "severity": "low",
        "title": "测试/内网地址硬编码",
        "regex": re.compile(
            r'https?://(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|[^\s"\'<>]*\.(?:test|local|internal))[^\s"\'<>]*'
        ),
        "recommendation": "域名集中配置并按环境切换，避免测试地址进入生产包。",
    },
    {
        "check": "2.9.3",
        "severity": "low",
        "title": "日志可能出现敏感字段",
        "regex": re.compile(
            r'Log\.[dvwiwe]\s*\([^;]{0,300}?(?i:password|passwd|pwd|token|secret|cookie|phone|mobile|idcard|身份证|手机号)'
        ),
        "manual_status": True,
        "recommendation": "release 关闭调试日志，敏感字段脱敏。",
    },
    {
        "check": "2.9.1",
        "severity": "high",
        "title": "文件使用全局可读写模式",
        "regex": re.compile(r'MODE_WORLD_(?:READABLE|WRITEABLE)'),
        "recommendation": "私有数据使用 MODE_PRIVATE。",
    },
    {
        "check": "2.4.5",
        "severity": "medium",
        "title": "动态注册广播接收器",
        "regex": re.compile(r'(?<!un)registerReceiver\s*\('),
        "manual_status": True,
        "recommendation": "使用应用内 action、签名权限或 LocalBroadcastManager，并校验来源。",
    },
    {
        "check": "2.4.2",
        "severity": "medium",
        "title": "SQL 语句拼接",
        "regex": re.compile(r'(?:rawQuery|execSQL|query)\s*\([^;]{0,300}?\+'),
        "recommendation": "使用参数化查询，避免拼接 selection/SQL。",
    },
    {
        "check": "2.2.3",
        "severity": "low",
        "title": "使用 SharedPreferences",
        "regex": re.compile(r'getSharedPreferences\s*\('),
        "manual_status": True,
        "recommendation": "确认其中是否保存明文敏感信息；必要时使用 EncryptedSharedPreferences。",
    },
    {
        "check": "2.2.2",
        "severity": "low",
        "title": "使用 SQLite 数据库",
        "regex": re.compile(r'(?:SQLiteDatabase\.(?:openOrCreateDatabase|openDatabase)|Room\.databaseBuilder)'),
        "manual_status": True,
        "recommendation": "确认数据库中是否保存明文敏感信息；必要时使用 SQLCipher。",
    },
]


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _source_snippet(line: str, match: Any, width: int = 90) -> str:
    start = max(0, match.start() - width)
    end = min(len(line), match.end() + width)
    return line[start:end].strip()[:320]


def _iter_source_files(root: str) -> Iterable[str]:
    for base, dirs, names in os.walk(root):
        dirs[:] = [name for name in dirs if name not in {"__pycache__", ".git", "build", "res", "resources"}]
        for name in names:
            if name.endswith((".java", ".kt")):
                yield os.path.join(base, name)


def audit_sources(
    package: str,
    analysis_dir: str,
    max_findings: int = MAX_FINDINGS,
    sources_dir: str = "",
) -> Dict[str, Any]:
    package_dir = os.path.join(analysis_dir, package)
    explicit = os.path.abspath(os.path.expanduser(sources_dir.strip())) if sources_dir.strip() else ""
    roots = [
        os.path.join(package_dir, "jadx", "sources"),
        os.path.join(package_dir, "jadx_dex", "sources"),
    ]
    if explicit:
        roots = [explicit]
    roots = [root for root in roots if os.path.isdir(root)]
    if not roots:
        return {
            "ok": False,
            "package": package,
            "roots": [],
            "scanned_files": 0,
            "findings": [],
            "coverage": {},
            "errors": ["未找到 jadx/sources，先运行 apk_analyze 并启用 jadx"],
            "limitations": ["没有反编译源码，无法做代码级审计。"],
        }
    findings: List[Dict[str, Any]] = []
    coverage: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []
    scanned = 0
    total_bytes = 0
    seen = set()
    for root in roots:
        for path in _iter_source_files(root):
            if scanned >= MAX_SOURCE_FILES or total_bytes >= MAX_SOURCE_BYTES or len(findings) >= max_findings:
                break
            name = os.path.basename(path)
            if name in {"R.java", "BuildConfig.java"}:
                continue
            try:
                size = os.path.getsize(path)
                if size > MAX_SOURCE_FILE_BYTES:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError as exc:
                errors.append(f"{path}: {exc}")
                continue
            scanned += 1
            total_bytes += len(text)
            relative = os.path.relpath(path, root).replace("\\", "/")
            for rule in SOURCE_RULES:
                if len(findings) >= max_findings:
                    break
                matches = 0
                last_line = 0
                if rule.get("multiline"):
                    for match in rule["regex"].finditer(text):
                        matches += 1
                        if matches > 8:
                            break
                        line_no = _line_of(text, match.start())
                        last_line = line_no
                        snippet = _source_snippet(text[max(0, match.start() - 200) : match.start()] + match.group(0), match)
                        key = (rule["check"], relative, line_no, rule["title"])
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(
                            finding(
                                rule["check"],
                                rule["severity"],
                                rule["title"],
                                f"{relative}:{line_no} {snippet}",
                                "source",
                                rule.get("recommendation", ""),
                            )
                        )
                else:
                    for line_no, line in enumerate(text.splitlines(), 1):
                        if rule.get("skip") and rule["skip"].search(line):
                            continue
                        for match in rule["regex"].finditer(line):
                            matches += 1
                            last_line = line_no
                            if matches > 20:
                                break
                            key = (rule["check"], relative, line_no, rule["title"])
                            if key in seen:
                                continue
                            seen.add(key)
                            findings.append(
                                finding(
                                    rule["check"],
                                    rule["severity"],
                                    rule["title"],
                                    f"{relative}:{line_no} {_source_snippet(line, match)}",
                                    "source",
                                    rule.get("recommendation", ""),
                                )
                            )
                            if len(findings) >= max_findings:
                                break
                if matches and not rule.get("manual_status"):
                    _set_coverage(coverage, rule["check"], "fail", f"{relative}:{last_line}", "source")
                elif matches:
                    _set_coverage(coverage, rule["check"], "manual", f"{relative}:{last_line}", "source")
            if scanned % 200 == 0:
                pass
    covered = {rule["check"] for rule in SOURCE_RULES}
    for check in covered:
        if check in coverage:
            continue
        if scanned:
            if check in {"2.4.5", "2.2.2", "2.2.3"}:
                _set_coverage(coverage, check, "manual", "未命中规则，仍需确认动态使用", "source")
            else:
                _set_coverage(coverage, check, "pass", "源码规则未命中", "source")
        else:
            _set_coverage(coverage, check, "not_tested", "没有可扫描源码", "source")
    findings.sort(key=lambda item: (_sev_rank(str(item.get("severity"))), item.get("check", ""), item.get("evidence", "")))
    return {
        "ok": True,
        "package": package,
        "roots": roots,
        "scanned_files": scanned,
        "findings": findings,
        "coverage": coverage,
        "summary": summarize_findings(findings),
        "errors": errors,
        "limitations": [
            "源码级规则只覆盖常见危险 API；命中需要结合上下文确认。",
            "加固/动态加载应用可能缺少关键类，未命中不代表安全。",
        ],
    }


# ── Captured traffic audit ───────────────────────────────────────────


SENSITIVE_BODY_PATTERNS = [
    ("password", re.compile(r'(?i)(?:password|passwd|pwd)\s*[=:]\s*["\']?([^&\s"\'<>]{3,})'), "high", "密码字段明文"),
    ("token", re.compile(r'(?i)(?:access_?token|refresh_?token|auth_?token|session_?id|sessionid)\s*[=:]\s*["\']?([A-Za-z0-9._~+/=-]{8,})'), "high", "令牌/会话明文"),
    ("jwt", re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'), "high", "JWT 明文"),
    ("phone", re.compile(r'(?<!\d)1[3-9]\d{9}(?!\d)'), "medium", "手机号明文"),
    ("idcard", re.compile(r'(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)'), "high", "身份证号明文"),
    ("secret", re.compile(r'(?i)(?:client_?secret|app_?secret|api_?key|access_?key)\s*[=:]\s*["\']?([A-Za-z0-9._~+/=-]{6,})'), "high", "密钥字段明文"),
]

INTEGRITY_KEY = re.compile(r'(?i)(?:^|[?&"\'])(?:sign|signature|sig|hmac|checksum|check_?sum|md5|sha\d*|hash|nonce|timestamp|ts|time)(?:["\']?\s*[=:]|["\']\s*:)')
INTEGRITY_NAME = re.compile(r'(?i)^(?:sign|signature|sig|hmac|checksum|check_?sum|md5|sha\d*|hash|nonce|timestamp|ts|time)$')
JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}')


def _redact(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:  # short secrets must not leak half of their characters
        return "***"
    return value[:2] + "***" + value[-2:]


def _redact_url(url: str) -> str:
    url = re.sub(
        r'(?i)((?:password|passwd|pwd|token|access_?token|refresh_?token|secret|client_?secret|app_?secret|api_?key|access_?key|authorization|auth|phone|mobile|idcard|session_?id)=)[^&\s]+',
        r"\1***",
        url,
    )
    return re.sub(r'(?<!\d)1[3-9]\d{9}(?!\d)', "1**********", url)


def _scan_sensitive_text(text: str, where: str, findings: List[Dict[str, Any]], seen: set, limit: int = 20) -> int:
    hits = 0
    if not text:
        return 0
    text = text[:200000]
    for kind, pattern, severity, title in SENSITIVE_BODY_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(1) if match.lastindex else match.group(0)
            if not value or len(value) < 3:
                continue
            key = (kind, where, value[:80])
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                finding(
                    "2.5.6",
                    severity,
                    title,
                    f"{where}: {kind}={_redact(value)}",
                    "traffic",
                    "敏感字段使用 TLS + 应用层加密，避免放入 URL 或明文日志。",
                )
            )
            hits += 1
            if hits >= limit:
                return hits
    return hits


def _header_pairs(text: str) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    for line in str(text or "").splitlines():
        if ":" in line:
            name, value = line.split(":", 1)
            pairs.append((name.strip(), value.strip()))
    return pairs


def audit_traffic(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    coverage: Dict[str, Dict[str, Any]] = {}
    cleartext: List[str] = []
    integrity_fields: List[str] = []
    sensitive_hits = 0
    token_seen = False
    cookie_issues: List[str] = []
    seen: set = set()
    for record in records:
        url = str(record.get("url", "") or "")
        method = str(record.get("method", "GET") or "GET")
        parsed = urlsplit(url)
        host = parsed.netloc
        if parsed.scheme == "http" and host and not re.search(r'(?i)^(?:localhost|127\.|10\.0\.2\.2|0\.0\.0\.0)(?::|$)', host):
            redacted = _redact_url(url)
            if redacted not in cleartext:
                cleartext.append(redacted)
        query_text = parsed.query
        body_text = str(record.get("req_body", "") or "")
        resp_text = str(record.get("resp_body", "") or "")
        for where, text in (("query", query_text), ("request", body_text)):
            sensitive_hits += _scan_sensitive_text(text, f"{method} {host}{parsed.path} {where}", findings, seen)
        if len(resp_text) <= 65536:
            sensitive_hits += _scan_sensitive_text(resp_text, f"{method} {host}{parsed.path} response", findings, seen)
        for key, _value in parse_qsl(query_text, keep_blank_values=True):
            if INTEGRITY_NAME.search(key):
                integrity_fields.append(f"{method} {host}{parsed.path}?{key}")
        for match in INTEGRITY_KEY.finditer(body_text[:65536]):
            integrity_fields.append(f"{method} {host}{parsed.path} body:{match.group(0)[:80]}")
        if JWT_RE.search(url) or JWT_RE.search(body_text[:65536]):
            token_seen = True
        headers = _header_pairs(str(record.get("req_headers", "")))
        for name, value in headers:
            if name.lower() == "authorization" and value:
                token_seen = True
            if name.lower() == "cookie" and value:
                token_seen = True
        for name, value in _header_pairs(str(record.get("resp_headers", ""))):
            if name.lower() != "set-cookie":
                continue
            lowered = value.lower()
            missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in lowered]
            if missing:
                cookie_issues.append(f"{host}{parsed.path}: 缺少 {'/'.join(missing)}")
                token_seen = True
    if cleartext:
        _add_finding(
            findings,
            finding("2.5.3", "high", "抓到明文 HTTP 请求", ", ".join(cleartext[:10]), "traffic"),
        )
        _set_coverage(coverage, "2.5.3", "fail", f"{len(cleartext)} 个 HTTP 请求", "traffic")
    elif records:
        _set_coverage(coverage, "2.5.3", "pass", "未发现明文 HTTP", "traffic")
    else:
        _set_coverage(coverage, "2.5.3", "not_tested", "没有抓包记录", "traffic")
    if sensitive_hits:
        _set_coverage(coverage, "2.5.6", "fail", f"{sensitive_hits} 个敏感字段命中", "traffic")
    elif records:
        _set_coverage(coverage, "2.5.6", "pass", "未命中密码/令牌/手机号/身份证规则", "traffic")
    else:
        _set_coverage(coverage, "2.5.6", "not_tested", "没有抓包记录", "traffic")
    if cookie_issues:
        _add_finding(
            findings,
            finding("2.6.3", "medium", "Cookie 缺少安全属性", "; ".join(cookie_issues[:10]), "traffic"),
        )
        _set_coverage(coverage, "2.6.3", "manual", "Cookie 安全属性不完整", "traffic")
    elif token_seen:
        _set_coverage(coverage, "2.6.3", "manual", "存在令牌/Cookie，需验证过期与吊销", "traffic")
    else:
        _set_coverage(coverage, "2.6.3", "not_tested", "未识别到可测试的会话令牌", "traffic")
    if integrity_fields:
        unique = sorted(set(integrity_fields))[:30]
        _add_finding(
            findings,
            finding("2.10.2", "info", "发现疑似完整性/防重放字段", ", ".join(unique), "traffic"),
        )
        _set_coverage(coverage, "2.10.2", "manual", "存在 sign/nonce/timestamp 字段，需重放验证", "traffic")
    elif records:
        _set_coverage(coverage, "2.10.2", "manual", "未识别到签名/nonce 字段，需人工重放", "traffic")
    else:
        _set_coverage(coverage, "2.10.2", "not_tested", "没有抓包记录", "traffic")
    if token_seen:
        _set_coverage(coverage, "2.6.1", "manual", "存在令牌，需跨设备验证设备绑定", "traffic")
    findings.sort(key=lambda item: (_sev_rank(str(item.get("severity"))), item.get("check", ""), item.get("title", "")))
    return {
        "ok": True,
        "records": len(records),
        "cleartext_urls": cleartext[:50],
        "integrity_candidates": sorted(set(integrity_fields))[:50],
        "cookie_issues": cookie_issues[:30],
        "findings": findings,
        "coverage": coverage,
        "summary": summarize_findings(findings),
        "limitations": [
            "只分析已经经过 Badger MITM 代理的记录；pinned/非 HTTP 流量可能缺失。",
            "重放与设备绑定必须由人工在授权环境验证。",
        ],
    }


# ── Runtime/device audit ─────────────────────────────────────────────


SECRET_GREP = (
    "password|passwd|pwd|secret|token|api[_-]?key|authorization|bearer|"
    "session|cookie|phone|mobile|idcard|身份证|手机号|jwt"
)
LOG_SECRET_RE = re.compile(
    r'(?i)(?:password|passwd|pwd|token|secret|cookie)\s*[=:]\s*[^\s,;]{3,}'
    r'|(?<!\d)1[3-9]\d{9}(?!\d)'
    r'|(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)'
)


def _parse_ls_line(line: str) -> Optional[Dict[str, Any]]:
    parts = line.split(None, 7)
    if len(parts) < 8:
        return None
    mode = parts[0]
    if len(mode) < 10 or mode[0] not in "-dlbcps":
        return None
    return {
        "mode": mode,
        "owner": parts[2],
        "group": parts[3],
        "size": _int(parts[4], 0),
        "path": parts[7].strip(),
        "world_read": len(mode) >= 10 and mode[7] == "r",
        "world_write": len(mode) >= 10 and mode[8] == "w",
        "group_read": len(mode) >= 10 and mode[4] == "r",
        "group_write": len(mode) >= 10 and mode[5] == "w",
    }


def _redact_evidence(text: str) -> str:
    text = text.strip()[:400]
    text = re.sub(
        r'(?i)(password|passwd|pwd|token|secret|api_?key|access_?key|cookie)\s*[=:]\s*([^\s,;]{3,})',
        r"\1=***",
        text,
    )
    text = re.sub(r'(?i)\b(authorization\s*[=:]\s*)(?:bearer\s+|basic\s+)?[^\s,;]{3,}', r"\1***", text)
    text = re.sub(r'(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}', "Bearer ***", text)
    text = re.sub(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}', "eyJ***", text)
    text = re.sub(
        r'(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)',
        "******************",
        text,
    )
    text = re.sub(r'(?<!\d)1[3-9]\d{9}(?!\d)', "1**********", text)
    return text


def audit_device(session: Any, package: str, include_data: bool = True, include_logcat: bool = True) -> Dict[str, Any]:
    if not valid_package(package):
        raise ValueError(f"包名不合法: {package}")
    findings: List[Dict[str, Any]] = []
    coverage: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []
    files: List[Dict[str, Any]] = []
    secrets: List[Dict[str, Any]] = []

    def sh(command: str, timeout: int = 30) -> str:
        try:
            result = session.shell(command, timeout=timeout)
            return str(result.get("output", "") or "")
        except Exception as exc:
            errors.append(f"{command.split()[0]}: {exc}")
            return ""

    prop_output = sh("getprop", 20)
    props: Dict[str, str] = {}
    for line in prop_output.splitlines():
        match = re.match(r"\[([^\]]+)\]:\s*\[(.*)\]", line.strip())
        if match:
            props[match.group(1)] = match.group(2)
    serial = getattr(session, "serial", "")
    dumpsys = sh(f"dumpsys package {package}", 45)
    flags_text = " ".join(re.findall(r'(?:pkgFlags|flags|privateFlags)=\[([^\]]*)\]', dumpsys))
    package_debuggable = "DEBUGGABLE" in flags_text
    package_backup = "ALLOW_BACKUP" in flags_text
    target_match = re.search(r'targetSdk=(\d+)', dumpsys)
    min_match = re.search(r'minSdk=(\d+)', dumpsys)
    data_match = re.search(r'dataDir=(\S+)', dumpsys)
    data_dir = data_match.group(1) if data_match else f"/data/data/{package}"
    if "DEBUGGABLE" in flags_text:
        _add_finding(findings, finding("2.7.1", "high", "运行时应用可调试", f"pkgFlags={flags_text[:160]}", "device"))
        _set_coverage(coverage, "2.7.1", "fail", "pkgFlags 包含 DEBUGGABLE", "device")
    elif flags_text:
        _set_coverage(coverage, "2.7.1", "pass", "pkgFlags 不含 DEBUGGABLE", "device")
    else:
        _set_coverage(coverage, "2.7.1", "manual", "dumpsys 未返回 flags", "device")
    if "ALLOW_BACKUP" in flags_text:
        _add_finding(findings, finding("2.7.2", "high", "运行时允许备份", f"pkgFlags={flags_text[:160]}", "device"))
        _set_coverage(coverage, "2.7.2", "fail", "pkgFlags 包含 ALLOW_BACKUP", "device")
    elif flags_text:
        _set_coverage(coverage, "2.7.2", "pass", "pkgFlags 不含 ALLOW_BACKUP", "device")
    else:
        _set_coverage(coverage, "2.7.2", "manual", "dumpsys 未返回 flags", "device")

    root = False
    run_as = False
    access_mode = ""
    su_out = sh("su -c id", 8)
    if "uid=0" in su_out:
        root = True
        access_mode = "su"
    if not root:
        run_as_out = sh(f"run-as {package} id", 10)
        if "uid=" in run_as_out and "not debuggable" not in run_as_out.lower():
            run_as = True
            access_mode = "run-as"
    if not access_mode:
        errors.append("无法通过 run-as 或 su 读取应用私有目录（release 包需要 root）")

    def remote_cmd(inner: str) -> str:
        import shlex

        quoted = shlex.quote(inner)
        if root:
            return f"su -c {quoted}"
        if run_as:
            return f"run-as {package} sh -c {quoted}"
        return ""

    if include_data and access_mode:
        dir_out = sh(remote_cmd(f"ls -ld {data_dir}"), 20)
        dir_info = _parse_ls_line(dir_out.strip()) if dir_out.strip() else None
        if dir_info:
            if dir_info["world_read"] or dir_info["world_write"] or dir_info["group_read"] or dir_info["group_write"]:
                _add_finding(
                    findings,
                    finding("2.9.1", "high", "应用数据目录权限过宽", f"{data_dir} {dir_info['mode']}", "device"),
                )
                _set_coverage(coverage, "2.9.1", "fail", f"{data_dir} {dir_info['mode']}", "device")
        inventory = sh(remote_cmd(f"find {data_dir} -maxdepth 3 -type f -exec ls -l {{}} + 2>/dev/null | head -500"), 40)
        for line in inventory.splitlines():
            item = _parse_ls_line(line.strip())
            if not item:
                continue
            path = item["path"]
            if path.startswith(data_dir):
                path = "." + path[len(data_dir) :]
            item["path"] = path
            files.append(item)
            if item["world_read"] or item["world_write"] or item["group_read"] or item["group_write"]:
                _add_finding(
                    findings,
                    finding("2.9.1", "high", "数据文件权限过宽", f"{path} {item['mode']}", "device"),
                )
                _set_coverage(coverage, "2.9.1", "fail", f"{path} {item['mode']}", "device")
        if "2.9.1" not in coverage:
            _set_coverage(coverage, "2.9.1", "pass", f"{len(files)} 个文件均为私有权限", "device")
        grep_out = sh(remote_cmd(f"grep -R -n -E -i '{SECRET_GREP}' {data_dir} 2>/dev/null | head -100"), 45)
        for line in grep_out.splitlines():
            if not line.strip():
                continue
            lowered = line.lower()
            check = "2.9.2"
            title = "数据文件包含敏感字段"
            if "shared_prefs" in lowered:
                check = "2.2.3"
                title = "SharedPreferences 包含敏感字段"
            elif "databases" in lowered or ".db:" in lowered:
                check = "2.2.2"
                title = "SQLite 数据库包含敏感字段"
            item = {"check": check, "line": _redact_evidence(line), "file": line.split(":", 1)[0]}
            if len(secrets) < 100:
                secrets.append(item)
            _add_finding(findings, finding(check, "high", title, item["line"], "device"))
            _set_coverage(coverage, check, "fail", item["file"], "device")
        has_prefs = any("shared_prefs" in item["path"] for item in files)
        has_db = any("databases" in item["path"] or item["path"].endswith((".db", ".sqlite")) for item in files)
        if "2.2.3" not in coverage:
            _set_coverage(coverage, "2.2.3", "manual" if has_prefs else "pass", "存在 shared_prefs" if has_prefs else "未发现 shared_prefs", "device")
        if "2.2.2" not in coverage:
            _set_coverage(coverage, "2.2.2", "manual" if has_db else "pass", "存在 databases" if has_db else "未发现 databases", "device")
        if "2.9.2" not in coverage:
            _set_coverage(coverage, "2.9.2", "pass", "grep 未命中敏感字段", "device")
    elif include_data:
        for check in ("2.2.2", "2.2.3", "2.9.1", "2.9.2"):
            _set_coverage(coverage, check, "manual" if check != "2.9.1" else "not_tested", "无 root/run-as 权限", "device")

    if include_logcat:
        log_text = sh("logcat -d -t 500", 30)
        log_hits = []
        for line in log_text.splitlines():
            if LOG_SECRET_RE.search(line):
                log_hits.append(_redact_evidence(line))
                if len(log_hits) >= 30:
                    break
        if log_hits:
            _add_finding(
                findings,
                finding("2.9.3", "medium", "logcat 包含敏感信息", " | ".join(log_hits[:10]), "logcat"),
            )
            _set_coverage(coverage, "2.9.3", "fail", f"{len(log_hits)} 行命中", "device")
        elif log_text.strip():
            _set_coverage(coverage, "2.9.3", "pass", "最近 500 行未命中敏感规则", "device")
        else:
            _set_coverage(coverage, "2.9.3", "not_tested", "logcat 无输出", "device")

    emulator = (
        props.get("ro.kernel.qemu", "") == "1"
        or props.get("ro.hardware", "").lower() in {"goldfish", "ranchu"}
        or "sdk_gphone" in props.get("ro.product.model", "").lower()
    )
    root_env = root or props.get("ro.build.tags", "") == "test-keys" or props.get("ro.debuggable", "") == "1"
    for check, title in (("2.1.6", "模拟器检测"), ("2.1.7", "Root 检测")):
        _set_coverage(coverage, check, "manual", "仅记录运行环境，需验证应用自身检测逻辑", "device")
    if emulator:
        _add_finding(findings, finding("2.1.6", "info", "当前为模拟器环境", f"{props.get('ro.product.model','')} / {props.get('ro.hardware','')}", "device"))
    if root_env:
        _add_finding(findings, finding("2.1.7", "info", "当前环境具备 root/调试条件", f"tags={props.get('ro.build.tags','')} su={root} run-as={run_as}", "device"))
    _set_coverage(coverage, "2.6.2", "manual", "需要连续错误登录/解锁验证", "device")
    coverage["2.6.2"] = coverage.get("2.6.2") or {"check": "2.6.2", "status": "manual", "evidence": [], "source": ["device"]}
    findings.sort(key=lambda item: (_sev_rank(str(item.get("severity"))), item.get("check", ""), item.get("title", "")))
    return {
        "ok": True,
        "package": package,
        "serial": serial,
        "environment": {
            "manufacturer": props.get("ro.product.manufacturer", ""),
            "model": props.get("ro.product.model", ""),
            "android": props.get("ro.build.version.release", ""),
            "sdk": props.get("ro.build.version.sdk", ""),
            "tags": props.get("ro.build.tags", ""),
            "debuggable_rom": props.get("ro.debuggable", ""),
            "emulator": emulator,
            "root": root_env,
            "data_access": access_mode,
        },
        "package_flags": {
            "debuggable": package_debuggable,
            "allow_backup": package_backup,
            "target_sdk": _int(target_match.group(1), 0) if target_match else 0,
            "min_sdk": _int(min_match.group(1), 0) if min_match else 0,
            "data_dir": data_dir,
        },
        "data_dir": data_dir,
        "file_count": len(files),
        "files": files[:200],
        "secrets": secrets[:100],
        "findings": findings,
        "coverage": coverage,
        "summary": summarize_findings(findings),
        "errors": errors,
        "limitations": [
            "只读取应用私有目录与 logcat，不修改数据。release 包通常需要 root。",
            "未执行登录失败锁定、跨设备会话等破坏性/多设备测试。",
        ],
    }


# ── Checklist and report ─────────────────────────────────────────────


def checklist() -> Dict[str, Any]:
    items = []
    for check in CHECKS:
        item = dict(check)
        item["status"] = "not_tested"
        item["evidence"] = []
        item["sources"] = []
        items.append(item)
    return {
        "ok": True,
        "total": len(items),
        "items": items,
        "statuses": {"fail": 0, "manual": 0, "pass": 0, "not_tested": len(items)},
        "note": "只有拿到证据的检测项才能标记 pass；未执行/无法访问的项保持 not_tested 或 manual。",
    }


def merge_coverage(*results: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}
    for result in results:
        if not isinstance(result, dict):
            continue
        for check, item in (result.get("coverage") or {}).items():
            if check not in CHECK_INDEX or not isinstance(item, dict):
                continue
            _set_coverage(
                merged,
                check,
                str(item.get("status", "not_tested")),
                "; ".join(str(value) for value in item.get("evidence", []) if value),
                ", ".join(str(value) for value in item.get("source", []) if value),
            )
    return merged


def build_checklist(coverage: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    base = checklist()
    coverage = coverage or {}
    counts = {"fail": 0, "manual": 0, "pass": 0, "not_tested": 0}
    for item in base["items"]:
        cov = coverage.get(item["id"])
        if cov:
            item["status"] = str(cov.get("status", "not_tested"))
            item["evidence"] = list(cov.get("evidence", []))
            item["sources"] = list(cov.get("source", []))
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    base["statuses"] = counts
    return base


def _md(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def _status_label(status: str) -> str:
    return {
        "fail": "失败",
        "manual": "人工",
        "pass": "通过",
        "not_tested": "未测",
    }.get(status, status)


def render_report(
    package: str,
    apk_result: Optional[Dict[str, Any]],
    source_result: Optional[Dict[str, Any]],
    device_result: Optional[Dict[str, Any]],
    traffic_result: Optional[Dict[str, Any]],
    server_result: Optional[Dict[str, Any]] = None,
    generated: str = "",
) -> Dict[str, Any]:
    coverage = merge_coverage(
        apk_result or {}, source_result or {}, device_result or {}, traffic_result or {}
    )
    matrix = build_checklist(coverage)
    all_findings: List[Dict[str, Any]] = []
    for result in (apk_result, source_result, device_result, traffic_result, server_result):
        if isinstance(result, dict):
            all_findings.extend(result.get("findings") or [])
    all_findings.sort(key=lambda item: (_sev_rank(str(item.get("severity"))), item.get("check", ""), item.get("title", "")))
    generated = generated or time.strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"# Android 客户端安全测试报告 — {package}",
        "",
        f"- 生成时间: {generated}",
        "- 工具: Badger（ADB + Frida + MCP）",
        "- 范围: 静态 APK / 反编译源码 / 运行时数据 / 抓包流量",
        "",
        "## 摘要",
        "",
        "| 状态 | 数量 |",
        "|---|---:|",
    ]
    for status in ("fail", "manual", "pass", "not_tested"):
        lines.append(f"| {_status_label(status)} | {matrix['statuses'].get(status, 0)} |")
    lines.extend(["", "## 覆盖矩阵", "", "| 编号 | 检测项 | 状态 | 证据 |", "|---|---|---|---|"])
    for item in matrix["items"]:
        evidence = "; ".join(str(value) for value in item.get("evidence", []))[:220]
        lines.append(
            f"| {item['id']} | {_md(item['title'])} | {_status_label(item['status'])} | {_md(evidence)} |"
        )
    lines.extend(["", "## 发现", "", "| 级别 | 编号 | 标题 | 证据 | 修复建议 |", "|---|---|---|---|---|"])
    if all_findings:
        for item in all_findings[:300]:
            lines.append(
                f"| {_md(item.get('severity', 'info'))} | {_md(item.get('check', ''))} | "
                f"{_md(item.get('title', ''))} | {_md(str(item.get('evidence', ''))[:300])} | "
                f"{_md(str(item.get('recommendation', ''))[:220])} |"
            )
    else:
        lines.append("| - | - | 未发现自动化可确认的问题 | - | - |")
    if apk_result:
        manifest = apk_result.get("manifest") or {}
        app = manifest.get("application") or {}
        lines.extend(
            [
                "",
                "## APK / Manifest",
                "",
                f"- 包名: `{manifest.get('package', package)}` {manifest.get('version_name', '')} ({manifest.get('version_code', '')})",
                f"- SDK: min={manifest.get('min_sdk', '?')} target={manifest.get('target_sdk', '?')}",
                f"- debuggable={app.get('debuggable')} allowBackup={app.get('allow_backup')} "
                f"cleartext={app.get('uses_cleartext_traffic')} testOnly={app.get('test_only')}",
                f"- 导出组件: {sum(1 for c in manifest.get('components', []) if c.get('exported'))} / {len(manifest.get('components', []))}",
                f"- 签名: V1={apk_result.get('signature', {}).get('v1')} "
                f"V2={apk_result.get('signature', {}).get('v2')} V3={apk_result.get('signature', {}).get('v3')}",
                f"- 加固/壳特征: {', '.join(apk_result.get('packer', {}).get('hints', [])) or '无'}",
            ]
        )
    if source_result:
        lines.extend(
            [
                "",
                "## 源码审计",
                "",
                f"- 扫描文件: {source_result.get('scanned_files', 0)}",
                f"- 命中: {source_result.get('summary', {}).get('total', 0)}",
                f"- 目录: {', '.join(source_result.get('roots', [])) or '无'}",
            ]
        )
    if device_result:
        env = device_result.get("environment") or {}
        lines.extend(
            [
                "",
                "## 运行时 / 本地数据",
                "",
                f"- 设备: {env.get('manufacturer', '')} {env.get('model', '')} Android {env.get('android', '')} (SDK {env.get('sdk', '')})",
                f"- 环境: emulator={env.get('emulator')} root={env.get('root')} data_access={env.get('data_access')}",
                f"- 私有文件: {device_result.get('file_count', 0)}；敏感命中: {len(device_result.get('secrets', []))}",
            ]
        )
    if traffic_result:
        lines.extend(
            [
                "",
                "## 抓包 / 通信",
                "",
                f"- 记录数: {traffic_result.get('records', 0)}",
                f"- 明文 HTTP: {len(traffic_result.get('cleartext_urls', []))}",
                f"- 疑似完整性字段: {', '.join(traffic_result.get('integrity_candidates', [])[:10]) or '无'}",
            ]
        )
    if server_result:
        summary = server_result.get("summary") or {}
        lines.extend(
            [
                "",
                "## 服务端 / API 探测",
                "",
                f"- 探测请求: {server_result.get('requests', 0)}；检查项: {', '.join(server_result.get('checks', []))}",
                f"- 发现: 高危 {summary.get('high', 0)} / 中危 {summary.get('medium', 0)} / "
                f"低危 {summary.get('low', 0)} / 信息 {summary.get('info', 0)}",
                "- 未授权、IDOR、CORS、方法枚举与报错泄露均为自动化初筛，需人工确认业务影响。",
            ]
        )
    limitations = []
    for result in (apk_result, source_result, device_result, traffic_result, server_result):
        if isinstance(result, dict):
            limitations.extend(result.get("limitations") or [])
            limitations.extend(result.get("errors") or [])
    lines.extend(["", "## 限制与未测项", ""])
    for item in limitations[:40]:
        lines.append(f"- {item}")
    lines.append("- 人工项见覆盖矩阵；未取得证据的检测项不得视为通过。")
    content = "\n".join(lines) + "\n"
    return {
        "package": package,
        "coverage": coverage,
        "checklist": matrix,
        "findings": all_findings,
        "summary": summarize_findings(all_findings),
        "markdown": content,
        "generated": generated,
    }


def run_security_report(
    session: Any,
    package: str,
    apk_path: str = "",
    include_source: bool = True,
    include_device: bool = True,
    include_traffic: bool = True,
    output: str = "",
    include_server: bool = True,
) -> Dict[str, Any]:
    if not valid_package(package):
        raise ValueError(f"包名不合法: {package}")
    # Validate the destination first so a bad path fails before any audit work runs.
    output_target = resolve_output_path(output, REPORT_EXTENSIONS) if output.strip() else ""
    analysis_dir = getattr(session, "analysis_dir", os.path.join(os.getcwd(), "analysis"))
    errors: List[str] = []
    apk_result: Optional[Dict[str, Any]] = None
    source_result: Optional[Dict[str, Any]] = None
    device_result: Optional[Dict[str, Any]] = None
    traffic_result: Optional[Dict[str, Any]] = None
    server_result: Optional[Dict[str, Any]] = None
    if include_server:
        server_path = os.path.join(analysis_dir, package, "server_findings.json")
        if os.path.isfile(server_path):
            try:
                with open(server_path, "r", encoding="utf-8") as handle:
                    server_result = json.load(handle)
            except (OSError, ValueError) as exc:
                errors.append(f"读取服务端探测结果失败: {exc}")
        else:
            errors.append("没有 server_findings.json；先运行 api_scan(package=...) 探测服务端")
    files: List[str] = []
    if apk_path:
        files = resolve_apk_files(apk_path)
    else:
        local_dir = os.path.join(analysis_dir, package, "apk")
        files = resolve_apk_files(local_dir) if os.path.isdir(local_dir) else []
        if not files:
            try:
                pulled = session.pull_apks(package)
                files = [str(item) for item in pulled.get("apk_files", []) if str(item).lower().endswith(".apk")]
            except Exception as exc:
                errors.append(f"拉取 APK 失败: {exc}")
    if files:
        try:
            apk_result = audit_apk(files)
        except Exception as exc:
            errors.append(f"APK 审计失败: {exc}")
    else:
        errors.append("没有 APK 可审计；请用 apk_pull 或 apk_path 提供")
    if include_source:
        source_result = audit_sources(package, analysis_dir)
    if include_device:
        try:
            device_result = audit_device(session, package)
        except Exception as exc:
            errors.append(f"运行时审计失败: {exc}")
    if include_traffic:
        proxy = getattr(session, "proxy", None)
        records = proxy.records() if proxy is not None else []
        traffic_result = audit_traffic(records)
    report = render_report(
        package, apk_result, source_result, device_result, traffic_result, server_result
    )
    target = output_target or os.path.abspath(os.path.join(analysis_dir, package, "security_report.md"))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        handle.write(report["markdown"])
    json_path = os.path.splitext(target)[0] + ".json"
    payload = {
        "generated": report["generated"],
        "package": package,
        "apk": apk_result,
        "source": source_result,
        "device": device_result,
        "traffic": traffic_result,
        "server": server_result,
        "checklist": report["checklist"],
        "findings": report["findings"],
        "errors": errors,
        "limitations": [
            "本报告只包含 Badger 自动化可收集的证据；manual/not_tested 项必须人工验证。",
            "不得把未测试项写成通过。",
        ],
    }
    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
    return {
        "ok": True,
        "package": package,
        "path": target,
        "json_path": os.path.abspath(json_path),
        "summary": report["summary"],
        "statuses": report["checklist"]["statuses"],
        "findings": report["findings"][:120],
        "checks": report["checklist"]["items"],
        "errors": errors,
    }




