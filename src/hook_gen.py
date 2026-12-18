"""Generate Frida hook scripts from decompiled sources.

The AI does not have to hand-write JavaScript: this module finds the app
classes that touch crypto, networking, root/debug checks, storage and native
loading, then emits a runnable script into ``hook_scripts/generated/``.  The
script hooks the app's own methods (argument/return logging) plus a small set
of framework-level fallbacks so evidence keeps flowing even when the app class
names are obfuscated.

Generation is static: no device and no Frida session is involved.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

TOPICS: Dict[str, Dict[str, object]] = {
    "crypto": {
        "title": "加密与摘要",
        "pattern": re.compile(
            r"(javax\.crypto|SecretKeySpec|IvParameterSpec|Cipher\.getInstance|MessageDigest|"
            r"Mac\.getInstance|PBKDF2|KeyGenerator|Base64\.(?:encode|decode)|doFinal|"
            r"PBEKeySpec|GCMParameterSpec)"
        ),
    },
    "network": {
        "title": "网络与证书校验",
        "pattern": re.compile(
            r"(okhttp3|Interceptor|Retrofit|HttpsURLConnection|HttpURLConnection|SSLContext|"
            r"TrustManager|HostnameVerifier|SSLSocketFactory|CertificatePinner|WebView\.loadUrl|"
            r"setWebViewClient)"
        ),
    },
    "root": {
        "title": "Root / 模拟器 / 调试检测",
        "pattern": re.compile(
            r"(isRooted|checkRoot|/system/(?:xbin|bin)/su|Runtime\.getRuntime\(\)\.exec|"
            r"ProcessBuilder|isDebuggerConnected|waitForDebugger|ro\.debuggable|FINGERPRINT|"
            r"isEmulator|Build\.(?:MODEL|HARDWARE|PRODUCT)|/dev/qemu_pipe)"
        ),
    },
    "storage": {
        "title": "本地存储",
        "pattern": re.compile(
            r"(SharedPreferences|SQLiteDatabase|openOrCreateDatabase|getExternalStorage|"
            r"openFileOutput|openFileInput|ContentResolver\.query)"
        ),
    },
    "native": {
        "title": "Native 加载",
        "pattern": re.compile(r"(System\.loadLibrary|System\.load\(|native\s+[\w<>\[\]]+\s+\w+\s*\()"),
    },
}

_METHOD = re.compile(
    r"^[ \t]{2,}(?:@[\w.]+(?:\([^)]*\))?[ \t]*){0,8}"
    r"(?:(?:public|protected|private|static|final|synchronized|native|abstract|default|strictfp)[ \t]+){1,8}"
    r"[\w.$<>\[\],? ]{1,400}?[ \t]+(\w+)[ \t]*\(",
    re.MULTILINE,
)
_PACKAGE = re.compile(r"^[ \t]*package[ \t]+([\w.]+)[ \t]*;", re.MULTILINE)
_CLASS = re.compile(
    r"^[ \t]*(?:(?:public|protected|private|static|final|abstract|strictfp)[ \t]+){0,8}"
    r"(?:class|interface|enum)[ \t]+(\w+)",
    re.MULTILINE,
)
_SKIP_NAMES = {"if", "for", "while", "switch", "catch", "new", "return", "else", "do", "try"}


def _sanitize(value: str) -> str:
    return re.sub(r"[^0-9A-Za-z._-]+", "_", value).strip("._") or "package"


def _scan_file(path: str, topics: Sequence[str], class_filter: str, method_filter: str) -> Dict[str, object]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(1_000_000)
    except OSError:
        return {}
    package_match = _PACKAGE.search(text)
    class_match = _CLASS.search(text)
    if not package_match or not class_match:
        return {}
    simple = class_match.group(1)
    cls = f"{package_match.group(1)}.{simple}"
    if class_filter and class_filter.lower() not in cls.lower():
        return {}
    hits: Dict[str, List[str]] = {}
    matches = list(_METHOD.finditer(text))
    for index, match in enumerate(matches):
        name = match.group(1)
        if name in _SKIP_NAMES or name == simple:
            continue
        if method_filter and method_filter.lower() not in name.lower():
            continue
        body_end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        body = text[match.start(): min(body_end, match.start() + 8000)]
        if len(body) < 20:
            continue
        for topic in topics:
            pattern: re.Pattern = TOPICS[topic]["pattern"]  # type: ignore[index]
            if not pattern.search(body):
                continue
            methods = hits.setdefault(topic, [])
            if name not in methods and len(methods) < 12:
                methods.append(name)
    if not hits:
        return {}
    return {"class": cls, "file": path, "methods": hits}


def scan_sources(
    sources_root: str,
    topics: Sequence[str],
    class_filter: str = "",
    method_filter: str = "",
    max_files: int = 4000,
    max_targets: int = 60,
) -> Dict[str, object]:
    if not os.path.isdir(sources_root):
        raise FileNotFoundError(f"反编译源码目录不存在: {sources_root}")
    topics = [topic for topic in topics if topic in TOPICS]
    targets: Dict[str, List[Dict[str, object]]] = {topic: [] for topic in topics}
    scanned = 0
    matched_files = 0
    seen_classes: Dict[str, set] = {topic: set() for topic in topics}
    for base, _dirs, names in os.walk(sources_root):
        for name in sorted(names):
            if not name.endswith(".java"):
                continue
            scanned += 1
            if scanned > max_files:
                break
            path = os.path.join(base, name)
            try:
                if os.path.getsize(path) > 1_000_000:
                    continue
            except OSError:
                continue
            found = _scan_file(path, topics, class_filter, method_filter)
            if not found:
                continue
            matched_files += 1
            cls = str(found["class"])
            relative = os.path.relpath(path, sources_root).replace(os.sep, "/")
            for topic, methods in (found["methods"] or {}).items():  # type: ignore[union-attr]
                if topic in seen_classes and cls in seen_classes[topic]:
                    continue
                if len(targets[topic]) >= max_targets:
                    continue
                seen_classes[topic].add(cls)
                targets[topic].append({"cls": cls, "methods": methods, "file": relative})
        if scanned > max_files:
            break
    return {"scanned_files": scanned, "matched_files": matched_files, "targets": targets}


_HELPER = """'use strict';
// Badger auto-generated hook – {title} ({topic})
// package: {package}
// generated: {generated}
// 仅限你拥有或已获授权的应用测试。加载: frida_script_load(name="{filename}")
function __badger_str(value) {{
  try {{
    if (value === null || value === undefined) return String(value);
    if (typeof value === "string") return value.length > 2000 ? value.slice(0, 2000) + "…" : value;
    if (value instanceof ArrayBuffer) return "[ArrayBuffer " + value.byteLength + "]";
    var text = String(value);
    return text.length > 2000 ? text.slice(0, 2000) + "…" : text;
  }} catch (e) {{ return "<unprintable>"; }}
}}
function __badger_log(kind, payload) {{
  try {{ payload.type = "badger-hook"; payload.hook = kind; send(payload); }} catch (e) {{}}
}}
function __badger_hook(cls, method, kind) {{
  try {{
    var clazz = Java.use(cls);
    clazz[method].overloads.forEach(function (overload) {{
      overload.implementation = function () {{
        var args = Array.prototype.slice.call(arguments).map(__badger_str);
        __badger_log(kind, {{ cls: cls, method: method, args: args }});
        var result = overload.apply(this, arguments);
        __badger_log(kind, {{ cls: cls, method: method, result: __badger_str(result) }});
        return result;
      }};
    }});
  }} catch (e) {{
    __badger_log(kind + "-skip", {{ cls: cls, method: method, error: __badger_str(e) }});
  }}
}}
Java.perform(function () {{
  var targets = {targets};
  targets.forEach(function (target) {{
    target.methods.forEach(function (method) {{
      __badger_hook(target.cls, method, "{topic}");
    }});
  }});
{generic}
}});
"""

_GENERIC: Dict[str, str] = {
    "crypto": """  // 框架级兜底：即使包名被混淆也能抓到加解密调用
  try {
    var Cipher = Java.use("javax.crypto.Cipher");
    ["doFinal", "update", "init"].forEach(function (name) {
      Cipher[name].overloads.forEach(function (overload) {
        overload.implementation = function () {
          var args = Array.prototype.slice.call(arguments).map(__badger_str);
          __badger_log("crypto-framework", { cls: "javax.crypto.Cipher", method: name, args: args });
          return overload.apply(this, arguments);
        };
      });
    });
  } catch (e) { __badger_log("crypto-framework-skip", { error: __badger_str(e) }); }
  try {
    var Digest = Java.use("java.security.MessageDigest");
    var digest = Digest.digest.overload("[B");
    digest.implementation = function (input) {
      var result = digest.call(this, input);
      __badger_log("crypto-framework", { cls: "MessageDigest", method: "digest", result: __badger_str(result) });
      return result;
    };
  } catch (e) { __badger_log("crypto-framework-skip", { error: __badger_str(e) }); }""",
    "network": """  try {
    var Chain = Java.use("okhttp3.Interceptor$Chain");
    var proceed = Chain.proceed.overload("okhttp3.Request");
    proceed.implementation = function (request) {
      __badger_log("network", { cls: "okhttp3", method: "proceed", url: __badger_str(request.url().toString()) });
      var response = proceed.call(this, request);
      __badger_log("network", { cls: "okhttp3", method: "response", code: response.code() });
      return response;
    };
  } catch (e) { __badger_log("network-skip", { error: __badger_str(e) }); }
  try {
    var Verifier = Java.use("javax.net.ssl.HostnameVerifier");
    Verifier.verify.implementation = function (host, session) {
      var ok = this.verify(host, session);
      __badger_log("network", { cls: "HostnameVerifier", method: "verify", host: __badger_str(host), result: ok });
      return ok;
    };
  } catch (e) { __badger_log("network-skip", { error: __badger_str(e) }); }""",
    "root": """  try {
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overloads.forEach(function (overload) {
      overload.implementation = function () {
        var args = Array.prototype.slice.call(arguments).map(__badger_str);
        __badger_log("root", { cls: "Runtime", method: "exec", args: args });
        return overload.apply(this, arguments);
      };
    });
  } catch (e) { __badger_log("root-skip", { error: __badger_str(e) }); }
  try {
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function () {
      var result = this.isDebuggerConnected();
      __badger_log("root", { cls: "Debug", method: "isDebuggerConnected", result: result });
      return result;
    };
  } catch (e) { __badger_log("root-skip", { error: __badger_str(e) }); }""",
    "storage": """  try {
    var Editor = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
    ["putString", "putInt", "putBoolean", "putLong"].forEach(function (name) {
      Editor[name].overloads.forEach(function (overload) {
        overload.implementation = function () {
          var args = Array.prototype.slice.call(arguments).map(__badger_str);
          __badger_log("storage", { cls: "SharedPreferences", method: name, args: args });
          return overload.apply(this, arguments);
        };
      });
    });
  } catch (e) { __badger_log("storage-skip", { error: __badger_str(e) }); }
  try {
    var Db = Java.use("android.database.sqlite.SQLiteDatabase");
    ["rawQuery", "execSQL"].forEach(function (name) {
      Db[name].overloads.forEach(function (overload) {
        overload.implementation = function () {
          var args = Array.prototype.slice.call(arguments).map(__badger_str);
          __badger_log("storage", { cls: "SQLiteDatabase", method: name, args: args });
          return overload.apply(this, arguments);
        };
      });
    });
  } catch (e) { __badger_log("storage-skip", { error: __badger_str(e) }); }""",
    "native": """  try {
    var System = Java.use("java.lang.System");
    ["loadLibrary", "load"].forEach(function (name) {
      System[name].overloads.forEach(function (overload) {
        overload.implementation = function () {
          var args = Array.prototype.slice.call(arguments).map(__badger_str);
          __badger_log("native", { cls: "System", method: name, args: args });
          return overload.apply(this, arguments);
        };
      });
    });
  } catch (e) { __badger_log("native-skip", { error: __badger_str(e) }); }""",
}


def generate_script(package: str, topic: str, targets: Sequence[dict], filename: str) -> str:
    return _HELPER.format(
        title=TOPICS[topic]["title"],
        topic=topic,
        package=package,
        generated=time.strftime("%Y-%m-%d %H:%M:%S"),
        filename=filename,
        targets=json.dumps(list(targets), ensure_ascii=False),
        generic=_GENERIC.get(topic, ""),
    )


def generate(
    sources_root: str,
    package: str,
    output_dir: str,
    topics: Optional[Sequence[str]] = None,
    class_filter: str = "",
    method_filter: str = "",
    max_files: int = 4000,
    max_targets: int = 60,
) -> Dict[str, object]:
    """Scan sources and write one script per topic. Returns paths and targets."""
    selected = [str(topic).strip().lower() for topic in (topics or list(TOPICS)) if str(topic).strip()]
    unknown = [topic for topic in selected if topic not in TOPICS]
    if unknown:
        raise ValueError("未知 topic: " + ", ".join(unknown) + "；可选: " + ", ".join(TOPICS))
    if not selected:
        raise ValueError("topics 不能为空")
    scan = scan_sources(
        sources_root,
        selected,
        class_filter=class_filter,
        method_filter=method_filter,
        max_files=max_files,
        max_targets=max_targets,
    )
    os.makedirs(output_dir, exist_ok=True)
    scripts: List[dict] = []
    for topic in selected:
        targets = scan["targets"].get(topic, [])  # type: ignore[union-attr]
        filename = f"gen_{_sanitize(package)}_{topic}.js"
        path = os.path.join(output_dir, filename)
        source = generate_script(package, topic, targets, filename)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(source)
        scripts.append(
            {
                "topic": topic,
                "title": TOPICS[topic]["title"],
                "filename": filename,
                "path": os.path.abspath(path),
                "targets": len(targets),
                "classes": [item["cls"] for item in targets][:40],
                "bytes": len(source.encode("utf-8")),
            }
        )
    return {
        "ok": True,
        "package": package,
        "scanned_files": scan["scanned_files"],
        "matched_files": scan["matched_files"],
        "scripts": scripts,
        "hook_dir": os.path.abspath(output_dir),
        "note": "加载: frida_script_load(name='generated/<filename>')；仅限授权测试。",
    }
