"""Minimal, dependency-free MCP stdio server for Badger.

Protocol: JSON-RPC 2.0 over newline-delimited stdio, compatible with MCP
2024-11-05 / 2025-03-26 clients.  The server keeps one Android lab session
alive so an AI can select a device, install and launch an app, attach Frida,
poll captured HTTP traffic, inspect logcat, drive the UI and analyze APKs.

Run: python mcp_server.py
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import socket
import sys
import threading
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from src.automation import AutomationError, AutomationSession, MAX_TOOL_TEXT
from src.adbspy import AdbSpyError, AdbSpyServer
from src.auto_ops import AutoOps
from src.crypto_tools import analyze_payload, transform_payload
from src.dynamic_crypto import match_event_to_body, transform_with_event
from src.emulator import external_emulator_addresses
from src.mcp_log import call_finished, call_started, emit
from src.security_audit import (
    audit_apk,
    audit_device,
    audit_sources,
    audit_traffic,
    checklist,
    resolve_apk_files,
    run_security_report,
)
from src.source_index import SourceIndex

VERSION = "1.3.8"
PROTOCOL_VERSION = "2024-11-05"
# HTTP transport hardening: cap request bodies and only trust loopback Host headers.
MAX_REQUEST_BYTES = 8 * 1024 * 1024
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_WILDCARD_BINDS = frozenset({"", "0.0.0.0", "::"})


def _schema(properties: Optional[Dict[str, Any]] = None, required: Optional[List[str]] = None) -> Dict[str, Any]:
    return {
        "type": "object",
        "properties": properties or {},
        "required": required or [],
        "additionalProperties": False,
    }


def _str(description: str) -> Dict[str, str]:
    return {"type": "string", "description": description}


def _int(description: str, default: Optional[int] = None) -> Dict[str, Any]:
    item: Dict[str, Any] = {"type": "integer", "description": description}
    if default is not None:
        item["default"] = default
    return item


def _bool(description: str, default: bool = False) -> Dict[str, Any]:
    return {"type": "boolean", "description": description, "default": default}


def _headers(description: str) -> Dict[str, Any]:
    return {
        "description": description,
        "anyOf": [
            {"type": "string", "description": "raw block, one 'Name: value' per line"},
            {"type": "object", "additionalProperties": {"type": "string"}},
            {"type": "array", "items": {"type": "object"}},
        ],
    }


def _tool(name: str, description: str, schema: Dict[str, Any]) -> Dict[str, Any]:
    return {"name": name, "description": description, "inputSchema": schema}


TOOLS = [
    _tool(
        "system_status",
        "Show bundled adb/frida paths, versions, connected devices and current session state. Call this first.",
        _schema(),
    ),
    _tool(
        "auto_device",
        "Authorized testing only. One-call device setup: start/select an AVD or adb device, optionally install an APK and launch its package. Returns device and app state.",
        _schema(
            {
                "avd": _str("AVD name; starts and waits for boot when set"),
                "serial": _str("existing adb serial to select"),
                "address": _str("adb TCP address for a third-party emulator; takes precedence over serial"),
                "no_window": _bool("Start a requested AVD headless", False),
                "wipe_data": _bool("Wipe AVD data before boot", False),
                "timeout": _int("AVD boot timeout in seconds", 180),
                "apk_path": _str("optional local APK to install"),
                "package": _str("optional package to launch"),
                "launch": _bool("Launch package after setup", True),
                "reinstall": _bool("Reinstall the APK if it already exists", True),
            }
        ),
    ),
    _tool(
        "auto_reverse",
        "Authorized testing only. Pull/decompile an APK, scan secrets, audit the APK and decompiled Java sources, and optionally generate Frida hooks in one call. Large evidence is summarized; use analysis_* tools for details.",
        _schema(
            {
                "package": _str("installed package to pull, or a package label for a local APK"),
                "apk_path": _str("optional local APK file or directory; skips device pull"),
                "output_dir": _str("optional analysis output directory"),
                "jadx_path": _str("optional jadx executable path"),
                "use_jadx": _bool("Decompile Java sources and enable source audit/hooks", True),
                "top": _int("Findings returned per audit (max 200)", 40),
                "topics": {"type": "array", "items": {"type": "string"}, "description": "Hook topics; empty means all topics"},
                "generate_hooks": _bool("Generate Frida scripts after decompilation", True),
                "include_apk_audit": _bool("Run static APK manifest/signature audit", True),
                "include_source_audit": _bool("Run source-level security audit", True),
                "max_findings": _int("Maximum source findings to collect", 300),
                "class_filter": _str("only scan classes matching this text"),
                "method_filter": _str("only generate hooks for methods matching this text"),
                "max_targets": _int("Maximum hook targets per topic", 60),
                "install": _bool("Install apk_path before analysis", False),
                "launch": _bool("Launch package after installation", False),
                "avd": _str("optional AVD to start first"),
                "serial": _str("optional existing adb serial"),
                "no_window": _bool("Start a requested AVD headless", False),
            }
        ),
    ),
    _tool(
        "auto_capture",
        "Authorized testing only. Start the MITM proxy for a package, optionally launch it, collect captured endpoints, audit traffic, export HAR, and optionally probe already-captured endpoints. Intrusive probing is off by default.",
        _schema(
            {
                "package": _str("target package"),
                "apk_path": _str("optional local APK to install first"),
                "port": _int("local proxy port", 8899),
                "mode": _str("Frida mode: spawn or attach"),
                "install_ca": _bool("Install the Badger CA into the device trust store", True),
                "set_proxy": _bool("Set the device global HTTP proxy", True),
                "bypass_ssl": _bool("Inject universal SSL unpinning for the package", True),
                "auto_start_server": _bool("Start frida-server automatically", True),
                "avd": _str("optional AVD to start first"),
                "serial": _str("optional existing adb serial"),
                "no_window": _bool("Start a requested AVD headless", False),
                "install": _bool("Install apk_path before capture", False),
                "launch": _bool("Launch the app in attach mode or without Frida spawn", True),
                "wait_seconds": _int("Seconds to let the app generate traffic (0-120)", 8,),
                "limit": _int("Maximum captured events/endpoints to return", 200),
                "host": _str("optional host filter"),
                "save_har": _bool("Export captured traffic to HAR", True),
                "har_path": _str("optional HAR output path"),
                "scan": _bool("Probe captured endpoints (intrusive; off by default)", False),
                "checks": {"type": "array", "items": {"type": "string"}, "description": "api_scan checks"},
                "max_requests": _int("Maximum probe requests", 30),
                "timeout": {"type": "number", "description": "probe timeout in seconds", "default": 15},
            },
            ["package"],
        ),
    ),
    _tool(
        "auto_hook",
        "Authorized testing only. Generate Frida hooks for a scenario (network, crypto, storage, root, native, auth, all) and optionally load them into a new or existing session for the same package.",
        _schema(
            {
                "package": _str("target package"),
                "scenario": _str("network, crypto, storage, root, native, auth, traffic or all"),
                "topics": {"type": "array", "items": {"type": "string"}, "description": "explicit topics override scenario"},
                "mode": _str("Frida mode for a new session: spawn or attach"),
                "load": _bool("Load generated scripts after generation", True),
                "auto_start_server": _bool("Start frida-server automatically", True),
                "class_filter": _str("only scan classes matching this text"),
                "method_filter": _str("only generate hooks for methods matching this text"),
                "max_targets": _int("Maximum hook targets per topic", 60),
                "sources_dir": _str("optional decompiled sources root; defaults to analysis/<package>/jadx/sources"),
            },
            ["package"],
        ),
    ),
    _tool(
        "auto_api_recon",
        "Authorized testing only. Merge decompiled URLs/API paths/JS assets with captured traffic into a web/API inventory. Audits captured or referenced JavaScript statically (endpoints, source maps, secrets, DOM sinks) and writes an agent handoff JSON/Markdown. No active probing or script execution.",
        _schema(
            {
                "package": _str("target package / analysis label"),
                "sources_dir": _str("optional decompiled sources root; defaults to analysis/<package>/jadx/sources"),
                "decompile": _bool("Pull and jadx-decompile the APK first when sources are missing", False),
                "apk_path": _str("optional local APK for decompilation"),
                "output_dir": _str("optional analysis output directory"),
                "jadx_path": _str("optional jadx executable"),
                "use_jadx": _bool("Use jadx for decompilation", True),
                "host": _str("optional captured-host filter"),
                "limit": _int("Maximum endpoints returned", 200),
                "fetch_js": _bool("Fetch JS referenced by captured pages from hosts already in the capture", True),
                "max_js": _int("Maximum referenced JS files to fetch (0-60)", 20),
                "timeout": {"type": "number", "description": "per-request timeout seconds", "default": 15},
            },
            ["package"],
        ),
    ),
    _tool(
        "auto_app_pentest",
        "Authorized testing only. One-call app assessment: start certificate/proxy capture, optionally crawl visible UI feature points, poll captured traffic, build static+runtime API/JS inventory, optionally run api_scan, export HAR and write an agent handoff. UI tapping is bounded and destructive labels are skipped; active scanning is off by default.",
        _schema(
            {
                "package": _str("target package"),
                "apk_path": _str("optional local APK to install/decompile"),
                "port": _int("local proxy port", 8899),
                "mode": _str("Frida mode: spawn or attach"),
                "install_ca": _bool("Install the Badger CA into the device trust store", True),
                "set_proxy": _bool("Set the device global HTTP proxy", True),
                "bypass_ssl": _bool("Inject universal SSL unpinning", True),
                "auto_start_server": _bool("Start frida-server automatically", True),
                "avd": _str("optional AVD to start first"),
                "serial": _str("optional existing adb serial"),
                "no_window": _bool("Start a requested AVD headless", False),
                "install": _bool("Install apk_path before capture", False),
                "launch": _bool("Launch the app", True),
                "wait_seconds": _int("Initial traffic wait seconds (0-120)", 5),
                "limit": _int("Maximum endpoints/events returned", 200),
                "host": _str("optional host filter"),
                "crawl": _bool("Drive visible UI feature points after proxy start", True),
                "max_actions": _int("Maximum UI taps (0-100)", 20),
                "settle_seconds": {"type": "number", "description": "Wait after each tap", "default": 1.2},
                "max_scrolls": _int("Maximum scrolls per screen", 2),
                "max_actions_per_screen": _int("Maximum taps per screen", 4),
                "allow_destructive": _bool("Allow delete/logout/pay-labeled nodes (dangerous)", False),
                "allow_text": _str("Comma-separated labels explicitly allowed even if denylisted"),
                "deny_text": _str("Additional comma-separated label denylist"),
                "sources_dir": _str("optional decompiled sources root"),
                "decompile": _bool("Pull and jadx-decompile for static API/JS inventory", False),
                "use_jadx": _bool("Use jadx for decompilation", True),
                "jadx_path": _str("optional jadx executable"),
                "fetch_js": _bool("Fetch referenced JS from captured hosts", True),
                "max_js": _int("Maximum referenced JS files to fetch (0-60)", 20),
                "scan": _bool("Probe captured endpoints (intrusive; off by default)", False),
                "checks": {"type": "array", "items": {"type": "string"}, "description": "api_scan checks"},
                "max_requests": _int("Maximum probe requests", 30),
                "timeout": {"type": "number", "description": "probe/JS timeout seconds", "default": 15},
                "har_path": _str("optional HAR output path"),
            },
            ["package"],
        ),
    ),
    _tool("adb_devices", "List adb devices and their authorization state.", _schema()),
    _tool(
        "select_device",
        "Select an online device by serial for all following tools.",
        _schema({"serial": _str("adb serial, e.g. emulator-5554")}, ["serial"]),
    ),
    _tool(
        "adb_connect",
        "Connect adb to a TCP emulator/device, e.g. MuMu 127.0.0.1:7555, LDPlayer 127.0.0.1:5555.",
        _schema({"address": _str("host:port")}, ["address"]),
    ),
    _tool(
        "emulator_list",
        "List local Android AVDs and common third-party emulator adb addresses.",
        _schema(),
    ),
    _tool(
        "emulator_start",
        "Start an Android AVD. Set wait=true to block until sys.boot_completed=1.",
        _schema(
            {
                "avd": _str("AVD name from emulator_list"),
                "no_window": _bool("Run headless (no emulator window)", False),
                "wipe_data": _bool("Wipe AVD user data before boot", False),
                "wait": _bool("Wait for boot before returning", False),
                "timeout": _int("Boot timeout in seconds", 180),
            },
            ["avd"],
        ),
    ),
    _tool(
        "emulator_wait",
        "Wait for a running emulator to finish booting and select it.",
        _schema(
            {
                "serial": _str("optional emulator serial"),
                "avd": _str("optional expected AVD name"),
                "timeout": _int("timeout seconds", 180),
            }
        ),
    ),
    _tool(
        "emulator_stop",
        "Shut down a local AVD (`adb emu kill`).",
        _schema({"serial": _str("emulator serial; defaults to selected")}),
    ),
    _tool(
        "app_list",
        "List installed packages on the selected device. System apps are hidden by default.",
        _schema({"include_system": _bool("include system packages", False)}),
    ),
    _tool(
        "app_details",
        "Return version, code path, install times, PID and foreground state for one package.",
        _schema({"package": _str("Android package name")}, ["package"]),
    ),
    _tool(
        "app_install",
        "Install a local APK (or .apks) on the selected emulator/device with -r.",
        _schema(
            {"apk_path": _str("absolute or project-relative path"), "reinstall": _bool("replace existing", True)},
            ["apk_path"],
        ),
    ),
    _tool(
        "app_launch",
        "Launch an installed package and return its PID.",
        _schema({"package": _str("Android package name")}, ["package"]),
    ),
    _tool(
        "app_stop",
        "Force-stop an installed package.",
        _schema({"package": _str("Android package name")}, ["package"]),
    ),
    _tool("hooks_list", "List Frida hook scripts available to the AI.", _schema()),
    _tool(
        "hook_generate",
        "Generate Frida hook scripts from decompiled sources: finds crypto / network / root-detection / storage / native classes, hooks their methods and adds framework fallbacks. Writes hook_scripts/generated/ and returns loadable names.",
        _schema(
            {
                "package": _str("analysis directory name with jadx/sources"),
                "topics": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["crypto", "network", "root", "storage", "native"]},
                    "description": "default: all topics",
                },
                "class_filter": _str("substring filter on the class name"),
                "method_filter": _str("substring filter on hook method names"),
                "max_targets": _int("max classes per topic", 60),
            },
            ["package"],
        ),
    ),
    _tool(
        "frida_server_start",
        "Deploy and start the bundled frida-server matching the device ABI (may require adb root/su).",
        _schema({"auto_root": _bool("try adb root first", True)}),
    ),
    _tool(
        "frida_session_start",
        "Spawn or attach Frida, optionally loading hook scripts by filename.",
        _schema(
            {
                "package": _str("target package"),
                "mode": {"type": "string", "enum": ["spawn", "attach"], "default": "spawn"},
                "scripts": {"type": "array", "items": {"type": "string"}, "description": "hook filenames"},
                "auto_start_server": _bool("deploy/start bundled frida-server if needed", True),
            },
            ["package"],
        ),
    ),
    _tool(
        "frida_script_load",
        "Load another hook script, or inline JavaScript source, into the active Frida session.",
        _schema({"name": _str("hook filename or inline name"), "source": _str("optional inline JavaScript")}, ["name"]),
    ),
    _tool("frida_session_stop", "Detach the Frida session and unload all scripts.", _schema()),
    _tool(
        "capture_start",
        "Start a Frida session with http_trace.js and SSL bypass, clearing the capture buffer.",
        _schema(
            {
                "package": _str("target package"),
                "mode": {"type": "string", "enum": ["spawn", "attach"], "default": "spawn"},
                "scripts": {"type": "array", "items": {"type": "string"}, "description": "override hook list"},
                "auto_start_server": _bool("deploy/start frida-server", True),
            },
            ["package"],
        ),
    ),
    _tool(
        "capture_poll",
        "Read captured HTTP events incrementally (Frida http_trace + local proxy). Pass the previous cursor as `after`.",
        _schema({"after": _int("last cursor", 0), "limit": _int("max events", 100)}),
    ),
    _tool("capture_stop", "Stop the Frida capture session (buffered events are kept).", _schema()),
    _tool(
        "proxy_start",
        "Start a local HTTP/HTTPS MITM proxy, set the emulator global proxy via adb reverse, install the local CA, optionally inject universal_ssl_bypass.js, and optionally chain to an upstream Burp/Yakit proxy.",
        _schema(
            {
                "port": _int("host proxy port", 8899),
                "package": _str("optional package to spawn with SSL bypass"),
                "mode": {"type": "string", "enum": ["spawn", "attach"], "default": "spawn"},
                "install_ca": _bool("install local CA in system/user store (needs root)", True),
                "set_proxy": _bool("set Android global http_proxy", True),
                "bypass_ssl": _bool("inject universal_ssl_bypass.js when package is given", True),
                "auto_start_server": _bool("deploy/start frida-server when bypassing", True),
                "upstream_host": _str("optional Burp/Yakit HTTP proxy host; empty disables chaining"),
                "upstream_port": _int("upstream proxy port; 0 disables chaining", 0),
            }
        ),
    ),
    _tool("proxy_stop", "Clear the Android global proxy, remove adb reverse and stop the MITM proxy.", _schema()),
    _tool(
        "proxy_status",
        "Return proxy address, CA path, upstream proxy state, record count and running state.",
        _schema(),
    ),
    _tool(
        "proxy_endpoints",
        "Group captured requests by method + host + path and return query keys, counts and sample URLs.",
        _schema(),
    ),
    _tool(
        "api_surface",
        "Build a server-side API inventory from captured traffic: endpoints (path templates), query/body parameter names, auth headers, status codes and test hints. Start here before api_scan.",
        _schema(
            {
                "host": _str("host substring filter, e.g. api.example.com"),
                "source": _str("proxy, okhttp, mcp, mcp-probe or mcp-replay"),
                "limit": _int("max endpoints", 200),
            }
        ),
    ),
    _tool(
        "proxy_export_har",
        "Export all captured proxy requests as a HAR 1.2 file.",
        _schema({"path": _str("output .har path; defaults to analysis/captures_<time>.har")}),
    ),
    _tool(
        "traffic_search",
        "Filter captured HTTP traffic (proxy, Frida http_trace and AI-sent requests) by host/method/status/source/URL substring. Returns ids for traffic_get and http_replay.",
        _schema(
            {
                "host": _str("host substring, e.g. api.example.com"),
                "method": _str("HTTP method filter"),
                "contains": _str("URL / method / source substring"),
                "status": _int("exact status code; 0 = any", 0),
                "source": _str("proxy, okhttp, mcp or mcp-replay"),
                "after": _int("only ids greater than this cursor", 0),
                "limit": _int("max events", 100),
            }
        ),
    ),
    _tool(
        "traffic_get",
        "Return one captured request/response by id: full request line, headers, body and the response. Feed bodies to crypto_analyze/crypto_transform.",
        _schema({"id": _int("event id from traffic_search / capture_poll")}, ["id"]),
    ),
    _tool(
        "http_send",
        "Send a raw HTTP/1.1 request from the host (no device needed), record it into the capture buffer, and return status/headers/body. Use it to trigger an API for testing or to probe parameters. Authorized targets only.",
        _schema(
            {
                "method": {"type": "string", "description": "GET/POST/PUT/PATCH/DELETE", "default": "GET"},
                "url": _str("absolute http(s) URL including query string"),
                "headers": _headers("extra request headers; Host/Content-Length are managed"),
                "body": _str("request body text, or Base64 when body_base64=true"),
                "body_base64": _bool("decode body from Base64 (binary payloads)", False),
                "timeout": {"type": "number", "description": "seconds", "default": 30},
                "verify_tls": _bool("verify the server certificate", False),
                "follow_redirects": _bool("follow 301/302/303/307/308", False),
            },
            ["url"],
        ),
    ),
    _tool(
        "http_replay",
        "Replay a captured request by id with modified method/URL/headers/body, keep cookies and tokens unless overridden, and record the new exchange. The core primitive for IDOR, auth bypass, mass-assignment and replay tests.",
        _schema(
            {
                "id": _int("captured event id to replay"),
                "method": _str("override method"),
                "url": _str("override URL"),
                "headers": _headers("replace the whole header block"),
                "set_headers": _headers("merge/replace individual header names"),
                "remove_headers": {"type": "array", "items": {"type": "string"}, "description": "header names to drop"},
                "body": _str("override body; omitted keeps the captured body"),
                "body_base64": _bool("decode body from Base64", False),
                "timeout": {"type": "number", "description": "seconds", "default": 30},
                "verify_tls": _bool("verify the server certificate", False),
                "follow_redirects": _bool("follow redirects", False),
            },
            ["id"],
        ),
    ),
    _tool(
        "api_scan",
        "Actively probe captured endpoints: drop auth headers, bump object ids (IDOR), send an evil Origin (CORS), OPTIONS method discovery, and report stack-trace leaks. Every probe is recorded into the capture buffer. Authorized targets only.",
        _schema(
            {
                "ids": {"type": "array", "items": {"type": "integer"}, "description": "capture ids from traffic_search / api_surface"},
                "host": _str("host substring: probe every captured endpoint on this host"),
                "checks": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["errors", "unauth", "idor", "cors", "methods"]},
                    "description": "default: all",
                },
                "max_requests": _int("request budget", 30),
                "timeout": {"type": "number", "description": "per-request seconds", "default": 15},
                "package": _str("optional package name; saves findings to analysis/<package>/server_findings.json"),
            }
        ),
    ),
    _tool(
        "crypto_analyze",
        "Inspect a captured request/response body for Base64/hex/URL/JWT layers, encrypted JSON/form fields, entropy and hash-length hints. Pass Frida crypto_trace events to auto-match the key/IV that produced each field and decrypt it. Does not need a device.",
        _schema(
            {
                "data": _str("body, parameter value or whole captured packet"),
                "content_type": _str("optional Content-Type such as application/json or application/x-www-form-urlencoded"),
                "events": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Frida crypto events from crypto_trace.js / native_crypto_trace.js; enables byte-level body correlation and auto-decrypt",
                },
                "target": {
                    "type": "string",
                    "enum": ["req", "resp"],
                    "default": "req",
                    "description": "which captured body the data came from (used when events are supplied)",
                },
            },
            ["data"],
        ),
    ),
    _tool(
        "crypto_transform",
        "Decode, encrypt or decrypt a captured body. Supports AES CBC/ECB/CTR/CFB/OFB/GCM, DES/3DES, RC4, XOR and RSA (PEM). Use crypto_analyze first. Authorized testing only.",
        _schema(
            {
                "data": _str("input text, Base64 or hex"),
                "action": {"type": "string", "enum": ["decrypt", "encrypt", "decode", "analyze"], "default": "decrypt"},
                "algorithm": _str("AES, DES, 3DES, RC4, XOR or RSA; also accepts AES/CBC/PKCS5Padding"),
                "mode": _str("CBC, ECB, CTR, CFB, OFB or GCM"),
                "padding": _str("pkcs7, none, zero; RSA: oaep-sha256, oaep-sha1, pkcs1v15"),
                "key": _str("key material; RSA uses a PEM private/public key"),
                "key_format": _str("auto, hex, base64 or utf8"),
                "iv": _str("IV/nonce (hex, Base64 or UTF-8)"),
                "iv_format": _str("auto, hex, base64 or utf8"),
                "input_format": _str("auto, text, base64, hex or url"),
                "output_format": _str("text, base64 or hex"),
                "tag": _str("GCM authentication tag (hex or Base64)"),
                "tag_format": _str("auto, hex or base64"),
                "aad": _str("GCM additional authenticated data"),
                "max_output": _int("output byte cap", 4 * 1024 * 1024),
                "event": {
                    "type": "object",
                    "description": "optional one match.event from crypto_analyze; fills algorithm/mode/padding/key/IV/tag/AAD when key is omitted",
                },
            },
            ["data"],
        ),
    ),
    _tool(
        "analysis_packages",
        "List decompiled packages under analysis/ that have jadx/sources, with .java counts.",
        _schema(),
    ),
    _tool(
        "analysis_files",
        "List files in a decompiled package's jadx/sources. Pattern supports globs like *.java or com/example/*.java.",
        _schema(
            {
                "package": _str("analysis directory name, e.g. com.termux"),
                "pattern": {"type": "string", "description": "glob pattern", "default": "*.java"},
                "limit": _int("max files", 2000),
            },
            ["package"],
        ),
    ),
    _tool(
        "analysis_read",
        "Read a decompiled source file by relative path, optionally a line range. Capped at 2 MiB.",
        _schema(
            {
                "package": _str("analysis directory name"),
                "path": _str("path relative to jadx/sources"),
                "start_line": _int("first line, 1-based", 1),
                "end_line": _int("last line; 0 = EOF", 0),
                "max_bytes": _int("byte cap", 2 * 1024 * 1024),
            },
            ["package", "path"],
        ),
    ),
    _tool(
        "analysis_search",
        "Regex-search decompiled sources and return matching lines with context.",
        _schema(
            {
                "package": _str("analysis directory name"),
                "pattern": _str("Python regular expression"),
                "glob": {"type": "string", "description": "file glob", "default": "*.java"},
                "max_results": _int("max returned matches", 100),
                "context": _int("context lines around each match", 2),
            },
            ["package", "pattern"],
        ),
    ),
    _tool(
        "analysis_findings",
        "Return findings.json produced by the APK scanner for a package.",
        _schema(
            {"package": _str("analysis directory name"), "limit": _int("max findings", 500)},
            ["package"],
        ),
    ),
    _tool(
        "logcat_start",
        "Start streaming logcat with optional package/PID/level/tag/text filters.",
        _schema(
            {
                "package": _str("resolve PID for this package"),
                "pid": _int("PID filter"),
                "min_level": {"type": "string", "enum": ["V", "D", "I", "W", "E", "F"], "default": "V"},
                "tag": _str("tag substring"),
                "text": _str("message substring"),
            }
        ),
    ),
    _tool(
        "logcat_poll",
        "Read logcat events incrementally; pass the last cursor as `after`.",
        _schema({"after": _int("last cursor", 0), "limit": _int("max lines", 200)}),
    ),
    _tool("logcat_stop", "Stop the background logcat stream.", _schema()),
    _tool(
        "apk_pull",
        "Pull every base/split APK of an installed package into analysis/<package>/apk.",
        _schema({"package": _str("Android package name"), "output_dir": _str("optional output directory")}, ["package"]),
    ),
    _tool(
        "apk_decompile",
        "Run jadx on a device package or a local APK and return the source tree summary (analysis/<package>/jadx/sources) for analysis_read and hook_generate.",
        _schema(
            {
                "package": _str("installed package; pulls the APKs first"),
                "apk_path": _str("local APK file or directory"),
                "output_dir": _str("jadx output dir; defaults to analysis/<package>/jadx"),
                "jadx_path": _str("explicit jadx executable"),
                "clean": _bool("delete the output dir first", False),
                "timeout": _int("jadx timeout seconds", 1800),
            }
        ),
    ),
    _tool(
        "apk_analyze",
        "Pull (optional), optionally jadx-decompile, scan secrets and write findings.json/report.html.",
        _schema(
            {
                "package": _str("package to pull, optional if apk_path is set"),
                "apk_path": _str("local APK file or directory"),
                "output_dir": _str("output directory"),
                "use_jadx": _bool("use jadx when available", True),
                "jadx_path": _str("explicit jadx executable"),
                "top": _int("number of findings to return", 40),
            }
        ),
    ),
    _tool(
        "ui_dump",
        "Dump the current Android UI hierarchy to XML and return it (uiautomator).",
        _schema(),
    ),
    _tool(
        "ui_tap",
        "Tap screen coordinates.",
        _schema({"x": _int("x"), "y": _int("y")}, ["x", "y"]),
    ),
    _tool("ui_text", "Type text into the focused input field.", _schema({"text": _str("text to type")}, ["text"])),
    _tool(
        "ui_swipe",
        "Swipe between two screen coordinates.",
        _schema(
            {
                "x1": _int("start x"),
                "y1": _int("start y"),
                "x2": _int("end x"),
                "y2": _int("end y"),
                "duration_ms": _int("duration", 300),
            },
            ["x1", "y1", "x2", "y2"],
        ),
    ),
    _tool(
        "screen_capture",
        "Capture a PNG screenshot. Returned as an MCP image plus a saved path.",
        _schema(),
    ),
    _tool(
        "adb_shell",
        "Run an adb shell command on the selected device (advanced/authorized testing only).",
        _schema({"command": _str("shell command"), "timeout": _int("seconds", 60)}, ["command"]),
    ),
    _tool(
        "pentest_workflow",
        "Return the recommended authorized workflow for emulator + Frida + AI API capture.",
        _schema(),
    ),
    _tool(
        "security_checklist",
        "Return the 2.1-2.10 Android client security checklist with evidence-based status (pass/manual/fail/not_tested).",
        _schema(),
    ),
    _tool(
        "apk_security_audit",
        "Static APK audit: manifest, exported components, signature/Janus, debuggable/backup, cleartext, native ELF security/JNI/strings, certificates and packer/SDK hints. Authorized testing only.",
        _schema(
            {
                "package": _str("package name; uses analysis/<package>/apk or pulls from device"),
                "apk_path": _str("local APK file or directory (optional, overrides package)"),
            }
        ),
    ),
    _tool(
        "source_security_audit",
        "Audit jadx sources for hardcoded keys, AES-ECB/DES, TrustManager/HostnameVerifier, WebView SSL, HTTP URLs, SQL concat and logging.",
        _schema(
            {
                "package": _str("analysis directory name, e.g. com.example.app"),
                "max_findings": _int("finding cap", 300),
            },
            ["package"],
        ),
    ),
    _tool(
        "device_security_audit",
        "Read-only runtime audit: root/emulator, debuggable/allowBackup, /data/data permissions, plaintext secrets and logcat leaks. Does not launch components.",
        _schema(
            {
                "package": _str("package name"),
                "include_data": _bool("list/inspect private data dir", True),
                "include_logcat": _bool("scan recent logcat", True),
            },
            ["package"],
        ),
    ),
    _tool(
        "traffic_security_audit",
        "Audit captured proxy records for cleartext HTTP, plaintext passwords/tokens/phone/idcard, cookie flags, JWT and sign/nonce/timestamp fields.",
        _schema(),
    ),
    _tool(
        "security_report",
        "Aggregate APK, source, runtime and traffic audits into analysis/<package>/security_report.md + .json. Never marks untested checks as pass.",
        _schema(
            {
                "package": _str("package name"),
                "apk_path": _str("optional local APK file or directory"),
                "include_source": _bool("include jadx source audit", True),
                "include_device": _bool("include runtime audit", True),
                "include_traffic": _bool("include captured traffic audit", True),
                "include_server": _bool("include api_scan server findings from analysis/<package>/server_findings.json", True),
                "output": _str("optional Markdown output path"),
            },
            ["package"],
        ),
    ),
    _tool(
        "adbspy_start",
        "Start the ADBSpy loopback web console for authorized devices. Binds 127.0.0.1 on a random port and returns a one-time token URL; no LAN exposure.",
        _schema({"adb_path": _str("optional adb executable path; defaults to the session adb")}),
    ),
    _tool(
        "adbspy_stop",
        "Stop the ADBSpy web console and terminate any active terminal sessions.",
        _schema(),
    ),
    _tool(
        "adbspy_status",
        "Return ADBSpy running state, loopback URL/port and adb path. The access token is never returned.",
        _schema(),
    ),
]


class Client:
    def __init__(self, session: AutomationSession):
        self.session = session
        self.sources = SourceIndex(session.analysis_dir)
        self.auto = AutoOps(session)
        self._adbspy: Optional[AdbSpyServer] = None

    @staticmethod
    def _upstream_proxy(args: Dict[str, Any]) -> Optional[Tuple[str, int]]:
        host = str(args.get("upstream_host", "")).strip()
        try:
            port = int(args.get("upstream_port", 0) or 0)
        except (TypeError, ValueError) as exc:
            raise AutomationError("upstream_port 必须是数字") from exc
        if not host and not port:
            return None
        if not host:
            raise AutomationError("upstream_host 不能为空")
        if not 1 <= port <= 65535:
            raise AutomationError("upstream_port 必须在 1-65535 之间")
        return host, port

    def dispatch(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        """Return an MCP tool result payload."""
        handlers: Dict[str, Callable[[], Dict[str, Any]]] = {
            "system_status": lambda: self.session.status(),
            "auto_device": lambda: self.auto.device(
                avd=str(args.get("avd", "")),
                serial=str(args.get("serial", "")),
                address=str(args.get("address", "")),
                no_window=bool(args.get("no_window", False)),
                wipe_data=bool(args.get("wipe_data", False)),
                timeout=int(args.get("timeout", 180) or 180),
                apk_path=str(args.get("apk_path", "")),
                package=str(args.get("package", "")),
                launch=bool(args.get("launch", True)),
                reinstall=bool(args.get("reinstall", True)),
            ),
            "auto_reverse": lambda: self.auto.reverse(
                package=str(args.get("package", "")),
                apk_path=str(args.get("apk_path", "")),
                output_dir=str(args.get("output_dir", "")),
                jadx_path=str(args.get("jadx_path", "")),
                use_jadx=bool(args.get("use_jadx", True)),
                top=int(args.get("top", 40) or 40),
                topics=args.get("topics") or None,
                generate_hooks=bool(args.get("generate_hooks", True)),
                include_apk_audit=bool(args.get("include_apk_audit", True)),
                include_source_audit=bool(args.get("include_source_audit", True)),
                max_findings=int(args.get("max_findings", 300) or 300),
                class_filter=str(args.get("class_filter", "")),
                method_filter=str(args.get("method_filter", "")),
                max_targets=int(args.get("max_targets", 60) or 60),
                install=bool(args.get("install", False)),
                launch=bool(args.get("launch", False)),
                avd=str(args.get("avd", "")),
                serial=str(args.get("serial", "")),
                no_window=bool(args.get("no_window", False)),
            ),
            "auto_capture": lambda: self.auto.capture(
                package=str(args.get("package", "")),
                apk_path=str(args.get("apk_path", "")),
                port=int(args.get("port", 8899) or 8899),
                mode=str(args.get("mode", "spawn")),
                install_ca=bool(args.get("install_ca", True)),
                set_proxy=bool(args.get("set_proxy", True)),
                bypass_ssl=bool(args.get("bypass_ssl", True)),
                auto_start_server=bool(args.get("auto_start_server", True)),
                avd=str(args.get("avd", "")),
                serial=str(args.get("serial", "")),
                no_window=bool(args.get("no_window", False)),
                install=bool(args.get("install", False)),
                launch=bool(args.get("launch", True)),
                wait_seconds=int(args.get("wait_seconds", 8) or 0),
                limit=int(args.get("limit", 200) or 200),
                host=str(args.get("host", "")),
                save_har=bool(args.get("save_har", True)),
                har_path=str(args.get("har_path", "")),
                scan=bool(args.get("scan", False)),
                checks=args.get("checks") or None,
                max_requests=int(args.get("max_requests", 30) or 30),
                timeout=float(args.get("timeout", 15) or 15),
            ),
            "auto_hook": lambda: self.auto.hook(
                package=str(args.get("package", "")),
                scenario=str(args.get("scenario", "network")),
                topics=args.get("topics") or None,
                mode=str(args.get("mode", "spawn")),
                load=bool(args.get("load", True)),
                auto_start_server=bool(args.get("auto_start_server", True)),
                class_filter=str(args.get("class_filter", "")),
                method_filter=str(args.get("method_filter", "")),
                max_targets=int(args.get("max_targets", 60) or 60),
                sources_dir=str(args.get("sources_dir", "")),
            ),
            "auto_api_recon": lambda: self.auto.api_recon(
                package=str(args.get("package", "")),
                sources_dir=str(args.get("sources_dir", "")),
                decompile=bool(args.get("decompile", False)),
                apk_path=str(args.get("apk_path", "")),
                output_dir=str(args.get("output_dir", "")),
                jadx_path=str(args.get("jadx_path", "")),
                use_jadx=bool(args.get("use_jadx", True)),
                host=str(args.get("host", "")),
                limit=int(args.get("limit", 200) or 200),
                fetch_js=bool(args.get("fetch_js", True)),
                max_js=int(args.get("max_js", 20) or 0),
                timeout=float(args.get("timeout", 15) or 15),
            ),
            "auto_app_pentest": lambda: self.auto.app_pentest(
                package=str(args.get("package", "")),
                apk_path=str(args.get("apk_path", "")),
                port=int(args.get("port", 8899) or 8899),
                mode=str(args.get("mode", "spawn")),
                install_ca=bool(args.get("install_ca", True)),
                set_proxy=bool(args.get("set_proxy", True)),
                bypass_ssl=bool(args.get("bypass_ssl", True)),
                auto_start_server=bool(args.get("auto_start_server", True)),
                avd=str(args.get("avd", "")),
                serial=str(args.get("serial", "")),
                no_window=bool(args.get("no_window", False)),
                install=bool(args.get("install", False)),
                launch=bool(args.get("launch", True)),
                wait_seconds=int(args.get("wait_seconds", 5) or 0),
                limit=int(args.get("limit", 200) or 200),
                host=str(args.get("host", "")),
                crawl=bool(args.get("crawl", True)),
                max_actions=int(args.get("max_actions", 20) or 0),
                settle_seconds=float(args.get("settle_seconds", 1.2) or 0),
                max_scrolls=int(args.get("max_scrolls", 2) or 0),
                max_actions_per_screen=int(args.get("max_actions_per_screen", 4) or 4),
                allow_destructive=bool(args.get("allow_destructive", False)),
                allow_text=str(args.get("allow_text", "")),
                deny_text=str(args.get("deny_text", "")),
                sources_dir=str(args.get("sources_dir", "")),
                decompile=bool(args.get("decompile", False)),
                use_jadx=bool(args.get("use_jadx", True)),
                jadx_path=str(args.get("jadx_path", "")),
                fetch_js=bool(args.get("fetch_js", True)),
                max_js=int(args.get("max_js", 20) or 0),
                scan=bool(args.get("scan", False)),
                checks=args.get("checks") or None,
                max_requests=int(args.get("max_requests", 30) or 30),
                timeout=float(args.get("timeout", 15) or 15),
                har_path=str(args.get("har_path", "")),
            ),
            "adb_devices": lambda: self.session.list_devices(),
            "select_device": lambda: self._select(args),
            "adb_connect": lambda: self.session.connect_device(str(args.get("address", ""))),
            "emulator_list": lambda: self._emulators(),
            "emulator_start": lambda: self.session.start_emulator(
                str(args.get("avd", "")),
                bool(args.get("no_window", False)),
                bool(args.get("wipe_data", False)),
                bool(args.get("wait", False)),
                int(args.get("timeout", 180)),
            ),
            "emulator_wait": lambda: self.session.wait_emulator(
                int(args.get("timeout", 180)),
                str(args.get("serial", "")),
                str(args.get("avd", "")),
            ),
            "emulator_stop": lambda: self.session.stop_emulator(str(args.get("serial", ""))),
            "app_list": lambda: self.session.list_apps(bool(args.get("include_system", False))),
            "app_details": lambda: self.session.app_details(str(args.get("package", ""))),
            "app_install": lambda: self.session.install_app(
                str(args.get("apk_path", "")), bool(args.get("reinstall", True))
            ),
            "app_launch": lambda: self.session.launch_app(str(args.get("package", ""))),
            "app_stop": lambda: self.session.stop_app(str(args.get("package", ""))),
            "hooks_list": lambda: self.session.hooks(),
            "hook_generate": lambda: self.session.hook_generate(
                str(args.get("package", "")),
                args.get("topics") or None,
                str(args.get("class_filter", "")),
                str(args.get("method_filter", "")),
                int(args.get("max_targets", 60) or 60),
            ),
            "frida_server_start": lambda: self.session.ensure_frida_server(bool(args.get("auto_root", True))),
            "frida_session_start": lambda: self.session.start_session(
                str(args.get("package", "")),
                str(args.get("mode", "spawn")),
                args.get("scripts") or [],
                bool(args.get("auto_start_server", True)),
            ),
            "frida_script_load": lambda: self.session.inject_script(
                str(args.get("name", "")), str(args.get("source", ""))
            ),
            "frida_session_stop": lambda: self.session.stop_session(),
            "capture_start": lambda: self.session.start_capture(
                str(args.get("package", "")),
                str(args.get("mode", "spawn")),
                args.get("scripts") or None,
                bool(args.get("auto_start_server", True)),
            ),
            "capture_poll": lambda: self.session.capture_poll(
                int(args.get("after", 0)), int(args.get("limit", 100))
            ),
            "capture_stop": lambda: self.session.stop_capture(),
            "proxy_start": lambda: self.session.proxy_start(
                int(args.get("port", 8899)),
                str(args.get("package", "")),
                str(args.get("mode", "spawn")),
                bool(args.get("install_ca", True)),
                bool(args.get("set_proxy", True)),
                bool(args.get("bypass_ssl", True)),
                bool(args.get("auto_start_server", True)),
                upstream_proxy=self._upstream_proxy(args),
            ),
            "proxy_stop": lambda: self.session.proxy_stop(),
            "proxy_status": lambda: self.session.proxy_status(),
            "proxy_endpoints": lambda: self.session.proxy_endpoints(),
            "api_surface": lambda: self.session.api_surface(
                str(args.get("host", "")),
                str(args.get("source", "")),
                int(args.get("limit", 200) or 200),
            ),
            "proxy_export_har": lambda: self.session.proxy_export_har(str(args.get("path", ""))),
            "traffic_search": lambda: self.session.traffic_search(
                str(args.get("host", "")),
                str(args.get("method", "")),
                str(args.get("contains", "")),
                int(args.get("status", 0) or 0),
                str(args.get("source", "")),
                int(args.get("after", 0) or 0),
                int(args.get("limit", 100) or 100),
            ),
            "traffic_get": lambda: self.session.traffic_get(int(args.get("id", 0) or 0)),
            "http_send": lambda: self.session.traffic_send(
                str(args.get("method", "GET")),
                str(args.get("url", "")),
                headers=args.get("headers"),
                body=str(args.get("body", "")),
                body_base64=bool(args.get("body_base64", False)),
                timeout=float(args.get("timeout", 30) or 30),
                verify_tls=bool(args.get("verify_tls", False)),
                follow_redirects=bool(args.get("follow_redirects", False)),
            ),
            "http_replay": lambda: self.session.traffic_replay(
                int(args.get("id", 0) or 0),
                str(args.get("method", "")),
                str(args.get("url", "")),
                headers=args.get("headers"),
                body=args.get("body"),
                set_headers=args.get("set_headers"),
                remove_headers=args.get("remove_headers"),
                body_base64=bool(args.get("body_base64", False)),
                timeout=float(args.get("timeout", 30) or 30),
                verify_tls=bool(args.get("verify_tls", False)),
                follow_redirects=bool(args.get("follow_redirects", False)),
            ),
            "api_scan": lambda: self.session.api_scan(
                args.get("ids") or [],
                str(args.get("host", "")),
                args.get("checks") or None,
                int(args.get("max_requests", 30) or 30),
                float(args.get("timeout", 15) or 15),
                str(args.get("package", "")),
            ),
            "crypto_analyze": lambda: _mcp_crypto_analyze(args),
            "crypto_transform": lambda: _mcp_crypto_transform(args),
            "analysis_packages": lambda: self.sources.packages(),
            "analysis_files": lambda: self.sources.files(
                str(args.get("package", "")),
                str(args.get("pattern", "*.java")),
                int(args.get("limit", 2000)),
            ),
            "analysis_read": lambda: self.sources.read(
                str(args.get("package", "")),
                str(args.get("path", "")),
                int(args.get("start_line", 1)),
                int(args.get("end_line", 0)),
                int(args.get("max_bytes", 2 * 1024 * 1024)),
            ),
            "analysis_search": lambda: self.sources.search(
                str(args.get("package", "")),
                str(args.get("pattern", "")),
                str(args.get("glob", "*.java")),
                int(args.get("max_results", 100)),
                int(args.get("context", 2)),
            ),
            "analysis_findings": lambda: self.sources.findings(
                str(args.get("package", "")),
                int(args.get("limit", 500)),
            ),
            "logcat_start": lambda: self.session.start_logcat(
                str(args.get("package", "")),
                args.get("pid"),
                str(args.get("min_level", "V")),
                str(args.get("tag", "")),
                str(args.get("text", "")),
            ),
            "logcat_poll": lambda: self.session.poll_logcat(
                int(args.get("after", 0)), int(args.get("limit", 200))
            ),
            "logcat_stop": lambda: self.session.stop_logcat(),
            "apk_pull": lambda: self.session.pull_apks(
                str(args.get("package", "")), str(args.get("output_dir", ""))
            ),
            "apk_decompile": lambda: self.session.decompile_apk(
                str(args.get("package", "")),
                str(args.get("apk_path", "")),
                str(args.get("output_dir", "")),
                str(args.get("jadx_path", "")),
                bool(args.get("clean", False)),
                int(args.get("timeout", 1800) or 1800),
            ),
            "apk_analyze": lambda: self.session.analyze_apk(
                str(args.get("package", "")),
                str(args.get("apk_path", "")),
                str(args.get("output_dir", "")),
                bool(args.get("use_jadx", True)),
                str(args.get("jadx_path", "")),
                int(args.get("top", 40)),
            ),
            "ui_dump": lambda: self.session.ui_dump(),
            "ui_tap": lambda: self.session.ui_tap(int(args.get("x", 0)), int(args.get("y", 0))),
            "ui_text": lambda: self.session.ui_text(str(args.get("text", ""))),
            "ui_swipe": lambda: self.session.ui_swipe(
                int(args.get("x1", 0)),
                int(args.get("y1", 0)),
                int(args.get("x2", 0)),
                int(args.get("y2", 0)),
                int(args.get("duration_ms", 300)),
            ),
            "adb_shell": lambda: self.session.shell(
                str(args.get("command", "")), int(args.get("timeout", 60))
            ),
            "screen_capture": lambda: self.session.screen_capture(),
            "pentest_workflow": lambda: self._workflow(),
            "security_checklist": lambda: checklist(),
            "apk_security_audit": lambda: self._apk_security(args),
            "source_security_audit": lambda: audit_sources(
                str(args.get("package", "")),
                self.session.analysis_dir,
                int(args.get("max_findings", 300) or 300),
            ),
            "device_security_audit": lambda: audit_device(
                self.session,
                str(args.get("package", "")),
                bool(args.get("include_data", True)),
                bool(args.get("include_logcat", True)),
            ),
            "traffic_security_audit": lambda: self._traffic_security(),
            "security_report": lambda: run_security_report(
                self.session,
                str(args.get("package", "")),
                str(args.get("apk_path", "")),
                bool(args.get("include_source", True)),
                bool(args.get("include_device", True)),
                bool(args.get("include_traffic", True)),
                str(args.get("output", "")),
                bool(args.get("include_server", True)),
            ),
            "adbspy_start": lambda: self._adbspy_start(args),
            "adbspy_stop": lambda: self._adbspy_stop(),
            "adbspy_status": lambda: self._adbspy_status(),
        }
        handler = handlers.get(name)
        if handler is None:
            raise AutomationError(f"未知工具: {name}")
        return handler()

    def _select(self, args: Dict[str, Any]) -> Dict[str, Any]:
        serial = self.session.set_serial(str(args.get("serial", "")))
        devices = self.session.list_devices()
        return {"selected_serial": serial, "devices": devices.get("devices", [])}

    def _emulators(self) -> Dict[str, Any]:
        info = self.session.list_emulators()
        info["common_addresses"] = external_emulator_addresses()
        return info

    def _apk_security(self, args: Dict[str, Any]) -> Dict[str, Any]:
        package = str(args.get("package", "")).strip()
        target = str(args.get("apk_path", "")).strip()
        files: List[str] = []
        if target:
            files = resolve_apk_files(os.path.abspath(os.path.expanduser(target)))
        elif package:
            local = os.path.join(self.session.analysis_dir, package, "apk")
            files = resolve_apk_files(local) if os.path.isdir(local) else []
            if not files:
                pulled = self.session.pull_apks(package)
                files = [str(item) for item in pulled.get("apk_files", []) if str(item).lower().endswith(".apk")]
        if not files:
            raise AutomationError("没有找到 APK；请提供 apk_path 或先运行 apk_pull")
        return audit_apk(files)

    def _traffic_security(self) -> Dict[str, Any]:
        proxy = getattr(self.session, "proxy", None)
        records = proxy.records() if proxy is not None else []
        return audit_traffic(records[:5000])

    def _adbspy_start(self, args: Dict[str, Any]) -> Dict[str, Any]:
        if self._adbspy is not None and self._adbspy.running:
            return self._adbspy.status()
        adb_path = str(args.get("adb_path") or self.session.adb_path or "")
        server = AdbSpyServer(adb_path=adb_path)
        try:
            server.start()
        except AdbSpyError as exc:
            raise AutomationError(str(exc)) from exc
        self._adbspy = server
        payload = server.status()
        payload["note"] = "Open the URL in a local browser; the token is exchanged for an HttpOnly cookie."
        return payload

    def _adbspy_stop(self) -> Dict[str, Any]:
        server = self._adbspy
        self._adbspy = None
        if server is not None:
            server.stop()
        return {"running": False, "message": "ADBSpy stopped"}

    def _adbspy_status(self) -> Dict[str, Any]:
        if self._adbspy is None:
            return {
                "running": False,
                "url": "",
                "port": 0,
                "host": "127.0.0.1",
                "adb_path": self.session.adb_path,
                "token_set": False,
            }
        return self._adbspy.status()

    def _workflow(self) -> Dict[str, Any]:
        return {
            "authorization": "Only test apps you own or have written permission to assess.",
            "steps": [
                "system_status → adb_devices",
                "快速路径：auto_device(avd, apk_path, package) 一次完成启动/选择设备、安装与启动",
                "emulator_list → emulator_start(avd, wait=true) 或 adb_connect(127.0.0.1:7555)",
                "app_install(apk_path) → app_launch(package)",
                "快速路径：auto_reverse(package/apk_path) 一次完成拉取、jadx 反编译、Java/Native 敏感信息扫描、APK/源码审计与 Hook 生成",
                "proxy_start(package, mode='spawn') — 本地 MITM 代理 + adb reverse + CA + SSL 绕过",
                "快速路径：auto_capture(package, wait_seconds=15) 一次完成代理启动、流量采集、端点清点、HAR 与流量审计（scan=false 默认不主动发包）",
                "快速路径：auto_app_pentest(package, crawl=true, decompile=true) 完成证书/代理、自动触发 UI 功能点、抓包、静态+运行时 Web API/JS 清单和 agent handoff；scan=false 默认不主动探测",
                "静态/已有抓包：auto_api_recon(package, sources_dir=...) 合并反编译 URL/JS 与捕获流量，输出端点、JS 发现、agent_brief.json",
                "重启目标 App；或 ui_dump/ui_tap/ui_text 驱动界面触发 API",
                "capture_poll(after=cursor) 读取 HTTP 请求/响应；traffic_search 按 host/状态过滤",
                "traffic_get(id) 取完整请求包 → crypto_analyze/crypto_transform 解密字段",
                "http_send 主动触发接口（改参数/越权/重放），或 http_replay(id, set_headers/body) 改包重放",
                "对重放结果再 traffic_search(source='mcp-replay') 对比状态码、长度与响应体差异",
                "api_surface(host) 汇总服务端端点/参数/鉴权头 → api_scan(ids/host, checks=[unauth,idor,cors,methods,errors]) 自动探测并落盘 server_findings.json",
                "traffic_security_audit / security_report 汇总流量问题并落盘",
                "proxy_export_har(path) 导出 HAR 供 AI/人工审计",
                "logcat_start(package) → 复现后再 logcat_poll(after=cursor)",
                "screen_capture / ui_dump 获取视觉与控件证据",
                "apk_pull(package) → apk_analyze(package, use_jadx=true) 或 apk_decompile(package)",
                "analysis_packages → analysis_search(pattern) → analysis_read(path, start_line/end_line)",
                "hook_generate(package, topics=['crypto','network']) → frida_script_load(name='generated/gen_<package>_crypto.js')",
                "快速路径：auto_hook(package, scenario='crypto'|'network'|'storage'|'root'|'native'|'auth'|'all') 生成并加载场景 Hook；已有同包会话时直接注入",
                "analysis_findings(package) 读取静态扫描结果，再回到 analysis_read 复核证据",
                "capture_stop / logcat_stop → 生成 findings.json/report.html",
            ],
            "notes": [
                "proxy_start 使用 HTTP/1.1 MITM，可抓 OkHttp/HttpURLConnection/WebView 的明文请求；HTTP/2 会被降级。",
                "若代理不可用，capture_start 用 http_trace.js + universal_ssl_bypass.js 做 App 层捕获。",
                "Frida 需要设备 root；模拟器可 adb root，真机需要 su 或已授权 frida-server。",
                "服务端证书固定、Native 校验与不可绕过的反调试不在通用脚本保证范围内。",
                "http_send/http_replay 从主机直连，不带设备 Cookie/UA/证书，也不经过 App 的签名逻辑；需要设备会话时优先重放抓到的包并补 Header。",
            ],
        }


def _mcp_crypto_analyze(args: Dict[str, Any]) -> Dict[str, Any]:
    data = str(args.get("data", ""))
    content_type = str(args.get("content_type", ""))
    events = args.get("events") or []
    target = str(args.get("target", "req") or "req")
    if events:
        return match_event_to_body(data, events, content_type=content_type, target=target)
    return analyze_payload(data, content_type)


def _mcp_crypto_transform(args: Dict[str, Any]) -> Dict[str, Any]:
    event = args.get("event")
    if isinstance(event, dict) and not str(args.get("key", "") or "").strip():
        return transform_with_event(
            event,
            str(args.get("data", "")),
            action=str(args.get("action", "decrypt")),
            input_format=str(args.get("input_format", "")),
            output_format=str(args.get("output_format", "")),
            max_output=int(args.get("max_output", 4 * 1024 * 1024) or 4 * 1024 * 1024),
        )
    return transform_payload(
        str(args.get("data", "")),
        action=str(args.get("action", "decrypt")),
        algorithm=str(args.get("algorithm", "AES")),
        mode=str(args.get("mode", "CBC")),
        padding=str(args.get("padding", "pkcs7")),
        key=str(args.get("key", "")),
        key_format=str(args.get("key_format", "auto")),
        iv=str(args.get("iv", "")),
        iv_format=str(args.get("iv_format", "auto")),
        input_format=str(args.get("input_format", "")),
        output_format=str(args.get("output_format", "")),
        tag=str(args.get("tag", "")),
        tag_format=str(args.get("tag_format", "auto")),
        aad=str(args.get("aad", "")),
        max_output=int(args.get("max_output", 4 * 1024 * 1024) or 4 * 1024 * 1024),
    )


class McpServer:
    def __init__(self, session: AutomationSession, input_stream=None, output_stream=None):
        self.session = session
        self.client = Client(session)
        self.input = input_stream or sys.stdin
        self.output = output_stream or sys.stdout
        self._initialized = False

    def _write(self, payload: Dict[str, Any]) -> None:
        self.output.write(json.dumps(payload, ensure_ascii=False) + "\n")
        self.output.flush()

    def _error(self, msg_id: Any, code: int, message: str) -> None:
        self._write({"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}})

    def _tool_result(self, msg_id: Any, payload: Dict[str, Any], is_error: bool = False) -> None:
        text = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
        if len(text) > MAX_TOOL_TEXT:
            text = text[:MAX_TOOL_TEXT] + "\n...[truncated]"
        content: List[Dict[str, Any]] = [{"type": "text", "text": text}]
        self._write(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": content,
                    "structuredContent": payload,
                    "isError": bool(is_error),
                },
            }
        )

    def _handle(self, request: Dict[str, Any]) -> None:
        msg_id = request.get("id")
        method = str(request.get("method", ""))
        params = request.get("params") or {}
        if method == "initialize":
            self._initialized = True
            client = params.get("clientInfo") or {}
            emit(
                f"initialize {client.get('name', 'client')} {client.get('version', '')} "
                f"protocol={params.get('protocolVersion', '?')}"
            )
            self._write(
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "Badger", "version": VERSION},
                        "instructions": "Android app security lab. Authorized testing only. Call system_status, then pentest_workflow.",
                    },
                }
            )
            return
        if method == "notifications/initialized":
            return
        if method == "ping":
            self._write({"jsonrpc": "2.0", "id": msg_id, "result": {}})
            return
        if method == "tools/list":
            emit(f"tools/list -> {len(TOOLS)} tools")
            self._write({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}})
            return
        if method == "resources/list":
            self._write({"jsonrpc": "2.0", "id": msg_id, "result": {"resources": []}})
            return
        if method == "prompts/list":
            self._write({"jsonrpc": "2.0", "id": msg_id, "result": {"prompts": []}})
            return
        if method == "tools/call":
            name = str(params.get("name", ""))
            args = params.get("arguments") or {}
            started = call_started(name, args)
            if not isinstance(args, dict):
                payload = {"error": "arguments 必须是对象"}
                self._tool_result(msg_id, payload, True)
                call_finished(name, started, payload, True)
                return
            try:
                payload = self.client.dispatch(name, args)
                if name == "screen_capture" and isinstance(payload, dict):
                    path = str(payload.get("path", ""))
                    data = ""
                    try:
                        import base64

                        with open(path, "rb") as handle:
                            data = base64.b64encode(handle.read()).decode("ascii")
                    except OSError:
                        pass
                    content = [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]
                    if data:
                        content.append({"type": "image", "data": data, "mimeType": "image/png"})
                    self._write(
                        {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "result": {"content": content, "structuredContent": payload, "isError": False},
                        }
                    )
                    call_finished(name, started, payload)
                    return
                self._tool_result(msg_id, payload)
                call_finished(name, started, payload)
            except Exception as exc:
                message = str(exc) or type(exc).__name__
                payload = {"error": message, "tool": name}
                self._tool_result(msg_id, payload, True)
                call_finished(name, started, payload, True)
            return
        if msg_id is None:
            return
        self._error(msg_id, -32601, f"Method not found: {method}")

    def serve_forever(self) -> None:
        for raw in self.input:
            line = raw.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except ValueError:
                self._error(None, -32700, "Parse error")
                continue
            if not isinstance(request, dict):
                self._error(None, -32600, "Invalid Request")
                continue
            try:
                self._handle(request)
            except Exception as exc:
                if request.get("id") is not None:
                    self._error(request.get("id"), -32603, f"Internal error: {exc}")


class _ResponseBuffer:
    """Capture one JSON-RPC response without touching stdout."""

    def __init__(self) -> None:
        self.parts: List[str] = []

    def write(self, text: str) -> None:
        self.parts.append(text)

    def flush(self) -> None:
        pass


def process_request(session: AutomationSession, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Run one JSON-RPC request against the shared lab session."""
    buffer = _ResponseBuffer()
    McpServer(session, output_stream=buffer)._handle(request)
    for line in "".join(buffer.parts).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except ValueError:
            continue
        if isinstance(payload, dict):
            return payload
    return None


class _McpHttpHandler(BaseHTTPRequestHandler):
    server_version = f"Badger-mcp/{VERSION}"
    protocol_version = "HTTP/1.1"

    @property
    def mcp(self):
        return self.server.mcp

    def log_message(self, format: str, *args) -> None:
        return

    def _cors_origin(self) -> str:
        origin = self.headers.get("Origin", "")
        if not origin:
            return ""
        host = urlparse(origin).hostname or ""
        return origin if host in ("127.0.0.1", "localhost", "::1") else ""

    def _origin_allowed(self) -> bool:
        return not self.headers.get("Origin") or bool(self._cors_origin())

    def _host_allowed(self) -> bool:
        """Reject foreign Host headers (DNS rebinding) unless bound to a wildcard."""
        bound = str(getattr(self.mcp, "host", "") or "")
        if bound in _WILDCARD_BINDS:
            return True  # user explicitly exposed the service on the network
        raw = self.headers.get("Host", "")
        if not raw:
            return True  # HTTP/1.0 clients may omit Host
        try:
            host = urlparse("//" + raw).hostname or ""
        except ValueError:
            return False
        return host in _LOOPBACK_HOSTS or host == bound.lower()

    def _request_allowed(self) -> bool:
        if self._origin_allowed() and self._host_allowed():
            return True
        self._send_json(403, {"error": "origin not allowed"})
        return False

    def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        origin = self._cors_origin()
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, code: int) -> None:
        self.send_response(code)
        self.send_header("Content-Length", "0")
        origin = self._cors_origin()
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()

    def _read_json(self) -> Optional[Dict[str, Any]]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length > MAX_REQUEST_BYTES:
            self.close_connection = True  # body is left unread; do not reuse the socket
            self._send_json(413, {"error": "request body too large"})
            return None
        raw = self.rfile.read(max(0, length))
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json(
                400,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            )
            return None
        if not isinstance(payload, dict):
            self._send_json(
                400,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
            )
            return None
        return payload

    def do_OPTIONS(self) -> None:
        origin = self._cors_origin()
        if origin:
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Mcp-Session-Id, MCP-Protocol-Version")
        else:
            self.send_response(403)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_DELETE(self) -> None:
        if not self._request_allowed():
            return
        if urlparse(self.path).path == "/mcp":
            self._send_empty(204)
            return
        self._send_json(404, {"error": "not found"})

    def do_GET(self) -> None:
        if not self._request_allowed():
            return
        parsed = urlparse(self.path)
        if parsed.path in ("/health", "/healthz"):
            self._send_json(
                200,
                {
                    "ok": True,
                    "server": "Badger",
                    "version": VERSION,
                    "protocol": PROTOCOL_VERSION,
                    "transport": "http",
                    "tools": len(TOOLS),
                },
            )
            return
        if parsed.path in ("/sse", "/mcp"):
            self._stream_sse()
            return
        self._send_json(404, {"error": "not found", "paths": ["/mcp", "/sse", "/messages", "/health"]})

    def do_POST(self) -> None:
        if not self._request_allowed():
            return
        parsed = urlparse(self.path)
        request = self._read_json()
        if request is None:
            return
        if parsed.path == "/mcp":
            response = self.mcp.handle(request)
            if response is None:
                self._send_empty(202)
            else:
                self._send_json(200, response)
            return
        if parsed.path == "/messages":
            session_id = ""
            values = parse_qs(parsed.query).get("session_id") or []
            if values:
                session_id = values[0]
            channel = self.mcp.sse_sessions.get(session_id)
            if channel is None:
                self._send_json(404, {"error": "unknown SSE session"})
                return
            response = self.mcp.handle(request)
            if response is not None:
                try:
                    channel.put_nowait(response)
                except queue.Full:
                    pass
            self._send_empty(202)
            return
        self._send_json(404, {"error": "not found"})

    def _stream_sse(self) -> None:
        session_id = uuid.uuid4().hex
        channel: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=200)
        self.mcp.sse_sessions[session_id] = channel
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        origin = self._cors_origin()
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        try:
            endpoint = f"/messages?session_id={session_id}"
            self.wfile.write(
                f"event: endpoint\ndata: {endpoint}\n\n".encode("utf-8")
            )
            self.wfile.flush()
            while True:
                try:
                    payload = channel.get(timeout=15)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                data = json.dumps(payload, ensure_ascii=False)
                self.wfile.write(f"event: message\ndata: {data}\n\n".encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.mcp.sse_sessions.pop(session_id, None)


class McpHttpServer:
    """Local Streamable HTTP + legacy SSE transport for one lab session."""

    def __init__(
        self,
        session: AutomationSession,
        host: str = "127.0.0.1",
        port: int = 8765,
    ) -> None:
        self.session = session
        self._lock = threading.Lock()
        self.sse_sessions: Dict[str, "queue.Queue[Dict[str, Any]]"] = {}
        self.httpd = ThreadingHTTPServer((host, port), _McpHttpHandler)
        self.httpd.daemon_threads = True
        self.httpd.mcp = self

    @property
    def host(self) -> str:
        return str(self.httpd.server_address[0])

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/mcp"

    @property
    def client_url(self) -> str:
        """Address clients should use; wildcard binds need a real interface IP."""
        host = self.host
        if host in _WILDCARD_BINDS:
            host = _primary_lan_ip()
        return f"http://{host}:{self.port}/mcp"

    def handle(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self._lock:
            return process_request(self.session, request)

    def serve_forever(self) -> None:
        self.httpd.serve_forever(poll_interval=0.2)

    def shutdown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _primary_lan_ip() -> str:
    """Best-effort primary LAN IPv4; the UDP connect sends no packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            address = str(sock.getsockname()[0])
        if address and not address.startswith("127."):
            return address
    except OSError:
        pass
    return "127.0.0.1"


def _parse_http_address(value: str) -> tuple:
    text = str(value or "").strip()
    if not text:
        return "127.0.0.1", 8765
    if ":" not in text:
        return "127.0.0.1", int(text)
    host, _, port_text = text.rpartition(":")
    return host or "127.0.0.1", int(port_text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Badger MCP server (stdio or HTTP)")
    parser.add_argument("--adb", default="", help="explicit adb path")
    parser.add_argument("--serial", default="", help="initial device serial")
    parser.add_argument("--emulator", default="", help="explicit emulator executable")
    parser.add_argument(
        "--http",
        nargs="?",
        const="127.0.0.1:8765",
        default="",
        metavar="HOST:PORT",
        help="serve Streamable HTTP + SSE instead of stdio (default 127.0.0.1:8765)",
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="interactive terminal client for MCP tools (no Qt, Linux friendly)",
    )
    parser.add_argument(
        "--url",
        default="",
        help="with --cli/--tool, call a running MCP HTTP server instead of a local session",
    )
    parser.add_argument("--tool", default="", help="call one MCP tool and exit")
    parser.add_argument(
        "--args",
        default="{}",
        help="JSON object for --tool, or @file containing one (default {})",
    )
    parser.add_argument("--doctor", action="store_true", help="print CLI diagnostics and exit")
    parser.add_argument("--list-tools", action="store_true", help="list MCP tools and exit")
    parser.add_argument("--json", action="store_true", help="compact single-line JSON output")
    parser.add_argument("--version", action="version", version=f"Badger MCP {VERSION}")
    return parser


def _configure_stdio() -> None:
    """MCP stdio is UTF-8 even when Windows inherits a legacy code page."""
    for stream in (sys.stdin, sys.stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if not callable(reconfigure):
            continue
        try:
            reconfigure(encoding="utf-8")
        except (OSError, ValueError):
            pass


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cli or args.url or args.tool or args.doctor or args.list_tools:
        from src.mcp_cli import main as cli_main

        cli_argv: List[str] = []
        for flag, value in (
            ("--adb", args.adb),
            ("--serial", args.serial),
            ("--emulator", args.emulator),
            ("--url", args.url),
            ("--tool", args.tool),
            ("--args", args.args),
        ):
            if value:
                cli_argv.extend([flag, value])
        for flag, enabled in (
            ("--doctor", args.doctor),
            ("--list-tools", args.list_tools),
            ("--json", args.json),
        ):
            if enabled:
                cli_argv.append(flag)
        return cli_main(cli_argv)
    _configure_stdio()
    session = AutomationSession(adb_path=args.adb, serial=args.serial, on_event=lambda event: None)
    if args.emulator:
        session.emulator_path = args.emulator
    if args.http:
        host, port = _parse_http_address(args.http)
        http_server = McpHttpServer(session, host=host, port=port)
        if host in _WILDCARD_BINDS:
            emit(
                f"HTTP listening on {http_server.host}:{http_server.port} "
                f"(all interfaces; no auth, trusted LAN only)"
            )
            emit(f"Client URL: {http_server.client_url}")
        else:
            emit(f"HTTP listening on {http_server.url}")
        try:
            http_server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            http_server.shutdown()
            session.close()
        return 0
    server = McpServer(session)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        session.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
