"""Hook script catalog.

Built-in scripts live in ./hook_scripts.  Unknown .js files dropped into that
directory are still listed under "自定义" so the user can inject them.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict, List, Optional

CATEGORY_ORDER = ["TLS", "反检测", "网络", "数据", "组件", "逆向", "自定义"]

_BUILTINS: Dict[str, Dict[str, str]] = {
    "universal_ssl_bypass.js": {
        "title": "通用 SSL Pinning 绕过",
        "category": "TLS",
        "description": "TrustManager / OkHttp CertificatePinner / HostnameVerifier / WebView SSL 错误 / OpenSSL 原生校验",
    },
    "anti_emulator.js": {
        "title": "模拟器检测绕过",
        "category": "反检测",
        "description": "伪装 Build/SystemProperties/电话标识，隐藏模拟器文件与包（Java + native）",
    },
    "emulator_abi.js": {
        "title": "模拟器 ABI 兼容（SecNeo）",
        "category": "反检测",
        "description": "伪装 /proc/self/exe 为 AArch64，让只带 arm64 库的加固壳在 x86_64 模拟器加载 DexHelper",
    },
    "root_bypass.js": {
        "title": "Root 检测绕过",
        "category": "反检测",
        "description": "隐藏 su/Magisk/KernelSU 路径与包、伪装 Build 属性、拦截 root 命令",
    },
    "anti_debug.js": {
        "title": "反调试绕过",
        "category": "反检测",
        "description": "Debug.isDebuggerConnected / waitForDebugger / 调试属性",
    },
    "frida_bypass.js": {
        "title": "Frida 检测绕过（实验性）",
        "category": "反检测",
        "description": "隐藏 frida 包/文件/进程与 readlink 目标，清理 /proc maps/status/task/net 端口，过滤 dl_iterate_phdr 模块名并拦截 27042/27043 连接；伪装 TracerPid、pthread 名称与 ptrace；不覆盖内核隐藏或服务端判定",
    },
    "http_trace.js": {
        "title": "HTTP 抓包（OkHttp）",
        "category": "网络",
        "description": "OkHttp 请求/响应完整捕获；HttpURLConnection 记录 URL、状态码、请求与响应头",
    },
    "ssl_plaintext.js": {
        "title": "Native TLS 明文",
        "category": "网络",
        "description": "Hook SSL_read / SSL_write，查看 BoringSSL 明文（Flutter/Cronet）",
    },
    "native_io.js": {
        "title": "Native 文件与连接",
        "category": "网络",
        "description": "libc open/open64/openat/openat64 敏感路径、connect/sendto 目标地址",
    },
    "java_file_io.js": {
        "title": "Java 文件访问",
        "category": "数据",
        "description": "FileInputStream / FileOutputStream / RandomAccessFile / ContentResolver / SQLite 打开路径；只记录敏感路径，不读取内容",
    },
    "crypto_trace.js": {
        "title": "加密算法追踪",
        "category": "数据",
        "description": "Cipher / MessageDigest / Mac / Base64 摘要；SecretKeySpec / IvParameterSpec 参数与事件上限",
    },
    "native_crypto_trace.js": {
        "title": "Native 加密追踪（实验性）",
        "category": "数据",
        "description": "Hook BoringSSL/OpenSSL AES 与 EVP 导出，记录 key/IV/输入/输出，供动态加密关联与自动解密；静态链接或自定义引擎可能无符号，部分应用可能不稳定",
    },
    "sharedprefs_trace.js": {
        "title": "SharedPreferences 追踪",
        "category": "数据",
        "description": "Editor 写入（含 StringSet）即时追踪；getAll/读取在启动 6 秒后挂载，避免加固应用崩溃",
    },
    "sqlite_trace.js": {
        "title": "SQLite 语句追踪",
        "category": "数据",
        "description": "rawQuery / execSQL / insert / update / delete / compileStatement / SQLiteStatement 与参数",
    },
    "intent_trace.js": {
        "title": "Intent / 组件追踪",
        "category": "组件",
        "description": "Activity 跳转、广播、Service、数据 URI、flags 与 extras 明细",
    },
    "webview_debug.js": {
        "title": "WebView 调试",
        "category": "组件",
        "description": "强制开启 chrome://inspect，记录 loadUrl/loadData/postUrl 与 JS Bridge",
    },
    "dex_dump.js": {
        "title": "运行时 DEX 脱壳",
        "category": "逆向",
        "description": "记录 DexClassLoader / InMemoryDexClassLoader / DelegateLastClassLoader 入口并扫描内存 DEX，保存到 analysis/<包名>/dex_dump；不保证覆盖 VMP/native 自解密",
    },
    "obfuscation_trace.js": {
        "title": "混淆辅助追踪",
        "category": "逆向",
        "description": "记录 ClassLoader.loadClass/findClass、Class.forName、反射 Method/Constructor、动态代理元数据；辅助定位混淆入口，不自动还原控制流",
    },
}


@dataclass(frozen=True)
class HookInfo:
    filename: str
    title: str
    category: str
    description: str
    builtin: bool
    path: str


def _script_title(filename: str) -> str:
    name = filename.rsplit("/", 1)[-1][:-3]
    prefix = "gen_"
    if name.startswith(prefix):
        name = name[len(prefix):]
    return name.replace("_", " ")


def _script_entries(hook_dir: str) -> List[tuple]:
    entries: List[tuple] = []
    if not os.path.isdir(hook_dir):
        return entries
    for filename in sorted(os.listdir(hook_dir)):
        if filename.endswith(".js"):
            entries.append((filename, os.path.join(hook_dir, filename)))
    generated = os.path.join(hook_dir, "generated")
    if os.path.isdir(generated):
        for filename in sorted(os.listdir(generated)):
            if filename.endswith(".js"):
                entries.append(
                    ("generated/" + filename, os.path.join(generated, filename))
                )
    return entries


def discover_hooks(hook_dir: str) -> List[HookInfo]:
    hooks: List[HookInfo] = []
    for filename, path in _script_entries(hook_dir):
        meta = _BUILTINS.get(filename, {})
        hooks.append(
            HookInfo(
                filename=filename,
                title=meta.get("title", _script_title(filename)),
                category=meta.get("category", "自定义"),
                description=meta.get("description", "用户自定义脚本"),
                builtin=filename in _BUILTINS,
                path=path,
            )
        )
    order = {name: index for index, name in enumerate(CATEGORY_ORDER)}
    hooks.sort(key=lambda item: (order.get(item.category, 99), item.title))
    return hooks


def read_script(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def builtin_names() -> List[str]:
    return sorted(_BUILTINS)


def find_hook(hook_dir: str, filename: str) -> Optional[HookInfo]:
    wanted = str(filename or "").replace("\\", "/").strip()
    for hook in discover_hooks(hook_dir):
        if hook.filename == wanted or hook.filename.rsplit("/", 1)[-1] == wanted.rsplit("/", 1)[-1]:
            return hook
    return None
