"""High-level MCP orchestration for authorized Android app assessments.

The individual MCP tools expose one device/APK/traffic action at a time.  This
module composes them into stable pipelines an AI client can call without
repeating the same hand-written sequence:

* ``device``  — boot/connect/select an emulator, install and launch an app.
* ``reverse`` — pull/decompile an APK, scan secrets, audit APK and Java
  sources, and generate scenario hooks.
* ``capture`` — start the MITM proxy, drive the app, inventory endpoints,
  export HAR and optionally probe captured endpoints.
* ``hook``    — generate Frida scripts for a scenario and load them, or inject
  them into an existing session for the same package.
* ``api_recon`` — merge decompiled URLs/API paths/JS assets with captured
  traffic and write an agent handoff.
* ``app_pentest`` — certificate/proxy setup, bounded UI triggering, capture,
  API/JS recon, optional probing, HAR and handoff.

Everything is opt-in per call.  No pipeline silently enables destructive
actions, and all network probing is limited to endpoints already captured.
"""
from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional, Sequence

from .adb import valid_package
from .api_recon import (
    build_agent_brief,
    collect_runtime_assets,
    merge_inventory,
    save_artifacts,
    scan_sources,
)
from .automation import AutomationError
from .security_audit import audit_apk, audit_sources, audit_traffic
from .server_audit import build_surface
from .ui_crawler import crawl_ui

SCENARIOS: Dict[str, Sequence[str]] = {
    "network": ("network", "crypto"),
    "traffic": ("network", "crypto"),
    "crypto": ("crypto",),
    "storage": ("storage",),
    "root": ("root",),
    "native": ("native",),
    "auth": ("network", "crypto", "storage"),
    "all": ("crypto", "network", "root", "storage", "native"),
}

_MAX_WAIT = 120
_MAX_EVENTS = 500
_MAX_FINDINGS = 200


def _findings(result: Optional[Dict[str, Any]], limit: int = 40) -> Dict[str, Any]:
    """Keep the evidence summary small enough for an MCP tool result."""
    if not result:
        return {}
    keys = (
        "ok",
        "package",
        "scanned_files",
        "summary",
        "errors",
        "limitations",
        "roots",
        "apk_files",
        "base_apk",
        "signature",
        "packer",
        "sdk_hints",
        "network_security_configs",
        "native",
    )
    out = {key: result[key] for key in keys if key in result}
    items = result.get("findings") or []
    out["finding_count"] = len(items)
    out["findings"] = items[: max(1, min(int(limit), _MAX_FINDINGS))]
    return out


class AutoOps:
    """Stateful pipelines over :class:`~src.automation.AutomationSession`."""

    def __init__(self, session: Any):
        self.session = session

    # ── device selection ──────────────────────────────────────────────

    def _select_device(
        self,
        serial: str = "",
        avd: str = "",
        address: str = "",
        no_window: bool = False,
        wipe_data: bool = False,
        timeout: int = 180,
    ) -> Dict[str, Any]:
        """Resolve one device, starting an AVD only when explicitly requested."""
        session = self.session
        if address.strip():
            return {"mode": "adb_connect", "result": session.connect_device(address.strip())}
        if avd.strip():
            return {
                "mode": "avd",
                "result": session.start_emulator(
                    avd.strip(),
                    bool(no_window),
                    bool(wipe_data),
                    True,
                    max(10, int(timeout or 180)),
                ),
            }
        if serial.strip():
            selected = session.set_serial(serial.strip())
            return {"mode": "serial", "serial": selected}
        if getattr(session, "serial", ""):
            return {"mode": "existing", "serial": session.serial}

        devices = session.list_devices().get("devices") or []
        online = [item for item in devices if item.get("online")]
        if online:
            chosen = str(online[0].get("serial", ""))
            if not chosen:
                raise AutomationError("在线设备缺少 serial，无法自动选择")
            session.set_serial(chosen)
            return {
                "mode": "auto",
                "serial": chosen,
                "auto_selected": True,
                "online_count": len(online),
            }

        info = session.list_emulators()
        avds = list(info.get("avds") or [])
        if len(avds) == 1:
            started = session.start_emulator(
                avds[0], bool(no_window), bool(wipe_data), True, max(10, int(timeout or 180))
            )
            return {"mode": "auto_avd", "result": started, "auto_selected": True}
        raise AutomationError(
            "没有在线设备，也没有唯一可自动启动的 AVD。"
            "请显式传 avd，或先用 emulator_list / adb_connect 选择设备。"
        )

    # ── device + app setup ───────────────────────────────────────────

    def device(
        self,
        avd: str = "",
        serial: str = "",
        address: str = "",
        no_window: bool = False,
        wipe_data: bool = False,
        timeout: int = 180,
        apk_path: str = "",
        package: str = "",
        launch: bool = True,
        reinstall: bool = True,
    ) -> Dict[str, Any]:
        selected = self._select_device(serial, avd, address, no_window, wipe_data, timeout)
        installed = None
        if apk_path.strip():
            installed = self.session.install_app(apk_path.strip(), bool(reinstall))
        launched = None
        if package.strip() and launch:
            launched = self.session.launch_app(package.strip())
        return {
            "ok": True,
            "device": selected,
            "install": installed,
            "launch": launched,
            "status": self.session.status(),
        }

    # ── static reverse engineering ───────────────────────────────────

    def reverse(
        self,
        package: str = "",
        apk_path: str = "",
        output_dir: str = "",
        jadx_path: str = "",
        use_jadx: bool = True,
        top: int = 40,
        topics: Optional[Sequence[str]] = None,
        generate_hooks: bool = True,
        include_apk_audit: bool = True,
        include_source_audit: bool = True,
        max_findings: int = 300,
        class_filter: str = "",
        method_filter: str = "",
        max_targets: int = 60,
        install: bool = False,
        launch: bool = False,
        avd: str = "",
        serial: str = "",
        no_window: bool = False,
    ) -> Dict[str, Any]:
        package = package.strip()
        apk_path = apk_path.strip()
        if not package and not apk_path:
            raise AutomationError("package 与 apk_path 至少提供一个")
        if package and not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")

        errors: List[str] = []
        device = None
        if avd or serial or install or launch:
            device = self._select_device(serial, avd, "", no_window, False, 180)
        if apk_path and install:
            self.session.install_app(apk_path, True)
        if launch:
            if not package:
                raise AutomationError("launch=true 需要 package")
            self.session.launch_app(package)

        analysis = self.session.analyze_apk(
            package=package,
            apk_path=apk_path,
            output_dir=output_dir,
            use_jadx=bool(use_jadx),
            jadx_path=jadx_path,
            top=max(1, min(int(top or 40), _MAX_FINDINGS)),
        )
        target = str(analysis.get("package") or package)
        apk_files = list(analysis.get("apk_files") or [])
        sources_dir = str(analysis.get("decompiled_dir") or "")
        analysis_errors = [str(item).strip() for item in (analysis.get("errors") or []) if str(item).strip()]
        errors.extend(f"主分析: {item}" for item in analysis_errors)
        if bool(use_jadx) and not sources_dir and (include_source_audit or generate_hooks):
            errors.append("未生成反编译源码，跳过源码审计与 Hook 生成")

        native = analysis.get("native") or {}
        secret_scan = {
            "finding_count": analysis.get("finding_count", 0),
            "counts": analysis.get("counts", {}),
            "decompiled_dir": analysis.get("decompiled_dir", ""),
            "findings_json": analysis.get("findings_json", ""),
            "native_json": analysis.get("native_json", ""),
            "report_html": analysis.get("report_html", ""),
            "errors": analysis.get("errors", []),
            "log_tail": analysis.get("log_tail", []),
            "findings": list(analysis.get("findings") or [])[: max(1, min(int(top or 40), _MAX_FINDINGS))],
        }

        apk_audit = None
        if include_apk_audit and apk_files:
            try:
                apk_audit = _findings(audit_apk(apk_files), limit=top)
            except Exception as exc:
                errors.append(f"APK 审计失败: {exc}")

        source_audit = None
        if include_source_audit and bool(use_jadx) and analysis.get("decompiled_dir"):
            try:
                source_audit = _findings(
                    audit_sources(
                        target,
                        self.session.analysis_dir,
                        max_findings,
                        sources_dir=sources_dir,
                    ),
                    limit=top,
                )
            except Exception as exc:
                errors.append(f"源码审计失败: {exc}")
        elif include_source_audit and not bool(use_jadx):
            errors.append("use_jadx=false，跳过源码审计与 Hook 生成")

        hooks = None
        if generate_hooks and bool(use_jadx) and analysis.get("decompiled_dir"):
            try:
                hooks = self.session.hook_generate(
                    target,
                    topics=topics or None,
                    class_filter=class_filter,
                    method_filter=method_filter,
                    max_targets=max(1, min(int(max_targets or 60), 200)),
                    sources_dir=sources_dir,
                )
                hooks = {
                    "ok": hooks.get("ok"),
                    "package": hooks.get("package"),
                    "scanned_files": hooks.get("scanned_files"),
                    "matched_files": hooks.get("matched_files"),
                    "hook_dir": hooks.get("hook_dir"),
                    "scripts": hooks.get("scripts", []),
                    "note": hooks.get("note", ""),
                }
            except Exception as exc:
                errors.append(f"Hook 生成失败: {exc}")

        return {
            "ok": not errors,
            "package": target,
            "device": device,
            "decompile": {
                "decompiled_dir": analysis.get("decompiled_dir", ""),
                "dumped_decompiled_dir": analysis.get("dumped_decompiled_dir", ""),
                "merged_java_files": analysis.get("merged_java_files", 0),
                "scanned_files": analysis.get("scanned_files", 0),
                "elapsed": analysis.get("elapsed", 0),
            },
            "secret_scan": secret_scan,
            "native": {
                "schema": native.get("schema", ""),
                "summary": native.get("summary", {}),
                "java": native.get("java", {}),
                "libs": [
                    {
                        key: lib.get(key)
                        for key in ("path", "apk", "abi", "arch", "bits", "size", "sha256", "security", "dynamic")
                    }
                    for lib in (native.get("libs") or [])[:40]
                ],
                "findings": list(native.get("findings") or [])[: max(1, min(int(top or 40), _MAX_FINDINGS))],
                "errors": list(native.get("errors") or [])[:20],
                "limitations": native.get("limitations", []),
            },
            "apk_audit": apk_audit,
            "source_audit": source_audit,
            "hooks": hooks,
            "errors": errors,
            "next": [
                "analysis_search/analysis_read 复核源码证据",
                "auto_hook(package, scenario='network') 生成并加载场景 Hook",
                "auto_capture(package) 采集运行时接口",
            ],
        }

    # ── runtime traffic collection ───────────────────────────────────

    def capture(
        self,
        package: str,
        apk_path: str = "",
        port: int = 8899,
        mode: str = "spawn",
        install_ca: bool = True,
        set_proxy: bool = True,
        bypass_ssl: bool = True,
        auto_start_server: bool = True,
        avd: str = "",
        serial: str = "",
        no_window: bool = False,
        install: bool = False,
        launch: bool = True,
        wait_seconds: int = 8,
        limit: int = 200,
        host: str = "",
        save_har: bool = True,
        har_path: str = "",
        scan: bool = False,
        checks: Optional[Sequence[str]] = None,
        max_requests: int = 30,
        timeout: float = 15.0,
    ) -> Dict[str, Any]:
        package = package.strip()
        if not package:
            raise AutomationError("package 不能为空")
        if not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")
        errors: List[str] = []

        device = self._select_device(serial, avd, "", no_window, False, 180)
        if apk_path.strip() and install:
            self.session.install_app(apk_path.strip(), True)

        mode_key = str(mode or "spawn").lower()
        # attach mode needs a running process before Frida can attach; spawn
        # mode is launched by proxy_start itself.
        if launch and mode_key == "attach":
            self.session.launch_app(package)

        proxy = self.session.proxy_start(
            int(port),
            package,
            mode_key,
            bool(install_ca),
            bool(set_proxy),
            bool(bypass_ssl),
            bool(auto_start_server),
        )
        frida_state = proxy.get("frida") if isinstance(proxy, dict) else None
        frida_error = str(frida_state.get("error", "")) if isinstance(frida_state, dict) else ""
        if frida_error:
            errors.append(f"SSL 绕过注入失败: {frida_error}")
        # spawn mode already starts the app through Frida; attach mode was
        # launched above. If spawn failed, launch normally so the capture window
        # is not wasted on a closed app. Calling am start on a healthy spawned
        # app can detach it, so keep skipping only in that case.
        spawned = mode_key == "spawn" and bypass_ssl and not frida_error
        if launch and mode_key != "attach" and not spawned:
            self.session.launch_app(package)

        time.sleep(max(0, min(int(wait_seconds or 0), _MAX_WAIT)))
        poll = self.session.capture_poll(0, max(1, min(int(limit or 200), _MAX_EVENTS)))
        surface = self.session.api_surface(host=host, source="proxy", limit=max(1, min(int(limit or 200), _MAX_EVENTS)))
        traffic = _findings(audit_traffic(self.session.capture.snapshot()), limit=40)

        har = None
        if save_har:
            target = har_path.strip() or os.path.join(
                self.session.analysis_dir, package, "capture.har"
            )
            try:
                har = self.session.proxy_export_har(target)
            except Exception as exc:
                errors.append(f"HAR 导出失败: {exc}")

        scan_result = None
        if scan:
            try:
                scan_result = self.session.api_scan(
                    [],
                    host=host,
                    checks=checks,
                    max_requests=max(1, min(int(max_requests or 30), 200)),
                    timeout=max(1.0, float(timeout or 15)),
                    package=package,
                )
            except Exception as exc:
                errors.append(f"接口探测失败: {exc}")

        return {
            "ok": not errors,
            "package": package,
            "device": device,
            "proxy": proxy,
            "capture": {
                "events": poll.get("events", []),
                "cursor": poll.get("cursor", 0),
                "active": poll.get("active", False),
                "total": poll.get("total", len(poll.get("events", []))),
            },
            "surface": surface,
            "traffic_audit": traffic,
            "har": har,
            "scan": scan_result,
            "errors": errors,
            "next": [
                "traffic_search/traffic_get 查看具体请求",
                "http_replay 修改参数验证越权",
                "auto_hook(package, scenario='crypto') 对加密参数下钩子",
            ],
        }

    # ── web/API inventory and full app pentest ───────────────────────

    def _sources_root(self, package: str, sources_dir: str, analysis: Optional[Dict[str, Any]] = None) -> str:
        explicit = str(sources_dir or "").strip()
        if explicit:
            return os.path.abspath(explicit)
        if analysis:
            found = str(analysis.get("decompiled_dir") or "").strip()
            if found:
                return os.path.abspath(found)
        if not package:
            return ""
        base = os.path.join(self.session.analysis_dir, package)
        for candidate in (
            os.path.join(base, "jadx", "sources"),
            os.path.join(base, "jadx_dex", "sources"),
            os.path.join(base, "jadx"),
            os.path.join(base, "jadx_dex"),
        ):
            if os.path.isdir(candidate):
                return os.path.abspath(candidate)
        return ""

    def api_recon(
        self,
        package: str = "",
        sources_dir: str = "",
        decompile: bool = False,
        apk_path: str = "",
        output_dir: str = "",
        jadx_path: str = "",
        use_jadx: bool = True,
        host: str = "",
        limit: int = 200,
        fetch_js: bool = True,
        max_js: int = 20,
        timeout: float = 15.0,
        scan: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Merge decompiled URLs/JS with captured HTTP traffic into a handoff."""
        package = str(package or "").strip()
        if package and not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")
        errors: List[str] = []
        analysis: Optional[Dict[str, Any]] = None
        if decompile:
            if not package and not apk_path.strip():
                raise AutomationError("decompile=true 需要 package 或 apk_path")
            try:
                analysis = self.session.analyze_apk(
                    package=package,
                    apk_path=apk_path.strip(),
                    output_dir=output_dir.strip(),
                    use_jadx=bool(use_jadx),
                    jadx_path=jadx_path.strip(),
                    top=40,
                )
                package = str(analysis.get("package") or package)
                for item in analysis.get("errors") or []:
                    errors.append(f"反编译: {item}")
            except Exception as exc:
                errors.append(f"反编译失败: {exc}")
        root = self._sources_root(package, sources_dir, analysis)
        static = scan_sources(root, package) if root else {
            "ok": False,
            "package": package,
            "sources_dir": "",
            "scanned_files": 0,
            "bytes": 0,
            "endpoints": [],
            "js_assets": [],
            "web_urls": [],
            "secrets": [],
            "findings": [],
            "errors": [],
            "limitations": ["未找到反编译源码；设置 sources_dir 或 decompile=true"],
        }
        errors.extend(static.get("errors") or [])

        records = self.session.capture.snapshot() if hasattr(self.session, "capture") else []
        # Active probes and fetched JS are not app feature traffic; keep them
        # out of the endpoint inventory, but their own results remain available.
        runtime_records = [
            item for item in records
            if str(item.get("source", "")).lower() not in ("mcp-probe", "mcp-js", "mcp-replay")
        ]
        runtime = build_surface(runtime_records, host=host, limit=max(1, min(int(limit or 200), 1000)))
        for item in runtime.get("endpoints") or []:
            item["seen_in_traffic"] = True
            item.setdefault("source_kind", "runtime")
        assets = collect_runtime_assets(
            runtime_records,
            self.session,
            fetch_js=bool(fetch_js),
            max_js=max(0, min(int(max_js or 0), 60)),
            timeout=max(1.0, min(float(timeout or 15), 120)),
        )
        errors.extend(assets.get("errors") or [])
        inventory = merge_inventory(static, runtime, assets, runtime_records, limit=limit)
        brief = build_agent_brief(package, inventory, static, runtime, scan=scan)
        public_assets = []
        for item in assets.get("assets") or []:
            public_assets.append({key: value for key, value in item.items() if key != "text"})
        payload: Dict[str, Any] = {
            "ok": not errors,
            "package": package,
            "sources": {
                "dir": static.get("sources_dir", ""),
                "scanned_files": static.get("scanned_files", 0),
                "bytes": static.get("bytes", 0),
                "decompiled": bool(analysis),
            },
            "static": {
                "endpoints": static.get("endpoints", [])[: max(1, min(int(limit or 200), 1000))],
                "js_assets": static.get("js_assets", [])[:60],
                "web_urls": static.get("web_urls", [])[:60],
                "secrets": static.get("secrets", [])[:80],
                "findings": static.get("findings", [])[:80],
            },
            "runtime": {
                "records": len(runtime_records),
                "endpoints": runtime.get("endpoints", [])[: max(1, min(int(limit or 200), 1000))],
                "hosts": runtime.get("hosts", []),
            },
            "js": {
                "assets": public_assets[:60],
                "endpoints": assets.get("endpoints", [])[:200],
                "findings": assets.get("findings", [])[:80],
                "pages": assets.get("pages", [])[:20],
                "skipped": assets.get("skipped", [])[:30],
            },
            "inventory": inventory,
            "agent_brief": brief,
            "artifacts": {},
            "errors": errors,
            "limitations": list(dict.fromkeys(
                list(static.get("limitations") or [])
                + list(assets.get("errors") or [])
                + ["JS 只做静态文本分析，不执行脚本；授权范围内的主动探测仍需 api_scan"]
            )),
        }
        try:
            payload["artifacts"] = save_artifacts(self.session.analysis_dir, package, payload, assets.get("assets"))
        except Exception as exc:
            errors.append(f"handoff 落盘失败: {exc}")
            payload["errors"] = errors
            payload["ok"] = False
        return payload

    def app_pentest(
        self,
        package: str,
        apk_path: str = "",
        port: int = 8899,
        mode: str = "spawn",
        install_ca: bool = True,
        set_proxy: bool = True,
        bypass_ssl: bool = True,
        auto_start_server: bool = True,
        avd: str = "",
        serial: str = "",
        no_window: bool = False,
        install: bool = False,
        launch: bool = True,
        wait_seconds: int = 5,
        limit: int = 200,
        host: str = "",
        crawl: bool = True,
        max_actions: int = 20,
        settle_seconds: float = 1.2,
        max_scrolls: int = 2,
        max_actions_per_screen: int = 4,
        allow_destructive: bool = False,
        allow_text: str = "",
        deny_text: str = "",
        sources_dir: str = "",
        decompile: bool = False,
        use_jadx: bool = True,
        jadx_path: str = "",
        fetch_js: bool = True,
        max_js: int = 20,
        scan: bool = False,
        checks: Optional[Sequence[str]] = None,
        max_requests: int = 30,
        timeout: float = 15.0,
        har_path: str = "",
    ) -> Dict[str, Any]:
        """Certificate + proxy + UI trigger + capture + recon + optional probe."""
        package = str(package or "").strip()
        if not package:
            raise AutomationError("package 不能为空")
        if not valid_package(package):
            raise AutomationError(f"包名不合法: {package}")
        errors: List[str] = []
        captured = self.capture(
            package=package,
            apk_path=apk_path,
            port=port,
            mode=mode,
            install_ca=install_ca,
            set_proxy=set_proxy,
            bypass_ssl=bypass_ssl,
            auto_start_server=auto_start_server,
            avd=avd,
            serial=serial,
            no_window=no_window,
            install=install,
            launch=launch,
            wait_seconds=wait_seconds,
            limit=limit,
            host=host,
            save_har=False,
            scan=False,
            timeout=timeout,
        )
        errors.extend(captured.get("errors") or [])
        cursor = int((captured.get("capture") or {}).get("cursor", 0) or 0)
        crawled = None
        if crawl:
            try:
                crawled = crawl_ui(
                    self.session,
                    package,
                    max_actions=max_actions,
                    settle_seconds=settle_seconds,
                    max_scrolls=max_scrolls,
                    max_actions_per_screen=max_actions_per_screen,
                    allow_destructive=allow_destructive,
                    allow_text=allow_text,
                    deny_text=deny_text,
                )
                errors.extend(crawled.get("errors") or [])
            except Exception as exc:
                errors.append(f"UI 自动遍历失败: {exc}")
        time.sleep(max(0.0, min(float(settle_seconds or 0), 5.0)))
        try:
            poll = self.session.capture_poll(cursor, max(1, min(int(limit or 200), 500)))
        except Exception as exc:
            poll = {"events": [], "cursor": cursor}
            errors.append(f"抓包轮询失败: {exc}")
        try:
            surface = self.session.api_surface(host=host, limit=max(1, min(int(limit or 200), 1000)))
        except Exception as exc:
            surface = {"endpoints": [], "total": 0}
            errors.append(f"端点汇总失败: {exc}")
        traffic = _findings(audit_traffic(self.session.capture.snapshot()), limit=40)

        scan_result = None
        if scan:
            try:
                scan_result = self.session.api_scan(
                    [],
                    host=host,
                    checks=checks,
                    max_requests=max(1, min(int(max_requests or 30), 200)),
                    timeout=max(1.0, min(float(timeout or 15), 120)),
                    package=package,
                )
            except Exception as exc:
                errors.append(f"接口主动探测失败: {exc}")

        recon = self.api_recon(
            package=package,
            sources_dir=sources_dir,
            decompile=decompile,
            apk_path=apk_path,
            use_jadx=use_jadx,
            jadx_path=jadx_path,
            host=host,
            limit=limit,
            fetch_js=fetch_js,
            max_js=max_js,
            timeout=timeout,
            scan=scan_result,
        )
        errors.extend(recon.get("errors") or [])

        har = None
        try:
            target = har_path.strip() or os.path.join(self.session.analysis_dir, package, "capture.har")
            har = self.session.proxy_export_har(target)
        except Exception as exc:
            errors.append(f"HAR 导出失败: {exc}")
        if har:
            recon.setdefault("artifacts", {})["har"] = har.get("path", target)
        server_path = (scan_result or {}).get("path", "")
        if server_path:
            recon.setdefault("artifacts", {})["server_findings"] = server_path
        if recon.get("agent_brief") is not None:
            recon["agent_brief"].setdefault("artifacts", {})["har"] = (har or {}).get("path", "")
            if server_path:
                recon["agent_brief"]["artifacts"]["server_findings"] = server_path
            recon["agent_brief"]["ui_actions"] = (crawled or {}).get("actions", [])[:40]
            # Refresh the brief after adding scan/HAR/UI metadata.
            try:
                save_artifacts(self.session.analysis_dir, package, recon, [])
            except Exception as exc:
                errors.append(f"handoff 更新失败: {exc}")
        return {
            "ok": not errors,
            "package": package,
            "mode": mode,
            "device": captured.get("device"),
            "proxy": captured.get("proxy"),
            "capture": {
                "initial": captured.get("capture"),
                "final": poll,
                "events": (poll or {}).get("events", []),
                "cursor": (poll or {}).get("cursor", cursor),
            },
            "crawl": crawled,
            "surface": surface,
            "traffic_audit": traffic,
            "recon": recon,
            "scan": scan_result,
            "agent_brief": recon.get("agent_brief"),
            "artifacts": dict(recon.get("artifacts") or {}, har=har),
            "errors": errors,
            "next": [
                "traffic_get(sample_id) 取完整请求并人工确认业务影响",
                "用户选择的 AI/agent 可读取 artifacts.agent_brief_json 与 artifacts.js_dir 继续服务端测试",
                "确认授权范围后再显式调用 api_scan 做越权/IDOR/CORS 主动探测",
            ],
        }

    # ── scenario hooks ───────────────────────────────────────────────

    def hook(
        self,
        package: str,
        scenario: str = "network",
        topics: Optional[Sequence[str]] = None,
        mode: str = "spawn",
        load: bool = True,
        auto_start_server: bool = True,
        class_filter: str = "",
        method_filter: str = "",
        max_targets: int = 60,
        sources_dir: str = "",
    ) -> Dict[str, Any]:
        package = package.strip()
        if not package:
            raise AutomationError("package 不能为空")
        scenario_key = str(scenario or "network").strip().lower()
        selected = list(topics or SCENARIOS.get(scenario_key, ()))
        if not selected:
            raise AutomationError(
                f"未知场景: {scenario}；可选: {', '.join(sorted(SCENARIOS))}，或显式传 topics"
            )
        generated = self.session.hook_generate(
            package,
            topics=selected,
            class_filter=class_filter,
            method_filter=method_filter,
            max_targets=max(1, min(int(max_targets or 60), 200)),
            sources_dir=sources_dir,
        )
        scripts = list(generated.get("scripts") or [])
        names = [str(item.get("filename", "")) for item in scripts if item.get("filename")]
        loaded: List[str] = []
        session_result = None
        errors: List[str] = []

        if load and names:
            frida = getattr(self.session, "frida", None)
            attached = bool(getattr(frida, "attached", False))
            attached_package = str(getattr(frida, "package", "") or "")
            try:
                if attached and attached_package == package:
                    for name in names:
                        self.session.inject_script(name)
                        loaded.append(name)
                else:
                    session_result = self.session.start_session(
                        package,
                        str(mode or "spawn"),
                        names,
                        bool(auto_start_server),
                    )
                    loaded = names
            except Exception as exc:
                errors.append(f"Hook 加载失败: {exc}")

        return {
            "ok": not errors,
            "package": package,
            "scenario": scenario_key,
            "topics": selected,
            "generated": {
                "ok": generated.get("ok"),
                "scanned_files": generated.get("scanned_files"),
                "matched_files": generated.get("matched_files"),
                "hook_dir": generated.get("hook_dir"),
                "scripts": scripts,
                "note": generated.get("note"),
            },
            "loaded": loaded,
            "session": session_result,
            "errors": errors,
            "next": [
                "capture_poll 查看 Hook 产生的 http 事件",
                "frida_session_stop 结束会话",
            ],
        }
