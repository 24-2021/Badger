"""Bounded UI exploration for authorized Android app API capture.

The crawler reads ``uiautomator`` XML, taps clickable nodes, waits for network
activity and returns to the previous screen.  It deliberately stays
conservative:

* destructive labels are skipped unless the caller explicitly allows them;
* only a bounded number of actions/screens are performed;
* a screen signature prevents endless re-tapping after Back;
* text fields are reported, not filled, because synthetic input changes app
  state and often requires test-account data the tool does not have.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from xml.etree import ElementTree

DEFAULT_DENY = (
    "退出登录", "退出", "注销", "注销账号", "删除", "删除账号", "清空", "清除数据",
    "恢复出厂", "卸载", "支付", "立即支付", "确认支付", "购买", "下单", "提交订单",
    "退款", "取消订单", "解绑", "停用", "禁用", "冻结", "举报", "拉黑", "格式化",
    "logout", "log out", "sign out", "delete", "remove", "clear data", "reset",
    "pay", "purchase", "checkout", "refund", "unlink", "deactivate", "disable",
)
NAVIGATION_DENY = ("返回", "返 回", "back", "navigate up", "关闭", "close", "取消", "cancel")
_SYSTEM_PACKAGES = {
    "com.android.systemui",
    "com.android.launcher",
    "com.android.launcher3",
    "com.google.android.apps.nexuslauncher",
    "com.android.permissioncontroller",
}
_INTERACTIVE_CLASSES = (
    "button", "textview", "imageview", "imagebutton", "checkbox", "radiobutton",
    "switch", "tab", "edittext", "recyclerview", "viewpager", "viewgroup",
)
_LAYOUT_CLASSES = ("framelayout", "linearlayout", "relativelayout", "constraintlayout")
_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")
_PRIORITY = (
    ("login", "登录", "sign in", "signin", "首页", "home", "我的", "mine", "profile",
     "订单", "order", "消息", "message", "搜索", "search", "设置", "setting",
     "分类", "category", "购物车", "cart", "钱包", "wallet", "发现", "discover"),
)


def read_ui_xml(session: Any) -> Dict[str, Any]:
    """Return the complete XML, preferring the saved file over a truncated field."""
    dumped = session.ui_dump()
    xml = str(dumped.get("xml", "") or "")
    path = str(dumped.get("path", "") or "")
    if path and os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                file_xml = handle.read()
            if "<hierarchy" in file_xml:
                xml = file_xml
        except OSError:
            pass
    return {"xml": xml, "path": path, "serial": dumped.get("serial", "")}


def _bounds(value: str) -> Tuple[int, int, int, int]:
    match = _BOUNDS_RE.search(str(value or ""))
    if not match:
        return 0, 0, 0, 0
    return tuple(int(item) for item in match.groups())  # type: ignore[return-value]


def parse_ui_nodes(xml: str) -> List[dict]:
    """Parse uiautomator nodes into plain dictionaries."""
    text = str(xml or "").strip()
    if not text:
        return []
    if "<?xml" in text and text.startswith("<?xml"):
        text = text[text.find("?>") + 2:].lstrip()
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        # A truncated dump is common when the hierarchy is huge; parse each
        # complete <node ... /> tag we can still read.
        nodes: List[dict] = []
        for match in re.finditer(r"<node\b([^>]*)>", text):
            attrs = dict(re.findall(r'([\w:-]+)="([^"]*)"', match.group(1)))
            if attrs:
                nodes.append(_node(attrs))
        return nodes
    nodes = []
    for element in root.iter():
        if not str(element.tag).endswith("node"):
            continue
        nodes.append(_node(dict(element.attrib)))
    return nodes


def _node(attrs: Dict[str, str]) -> dict:
    x1, y1, x2, y2 = _bounds(attrs.get("bounds", ""))
    return {
        "text": str(attrs.get("text", "") or ""),
        "content_desc": str(attrs.get("content-desc", "") or ""),
        "resource_id": str(attrs.get("resource-id", "") or ""),
        "class": str(attrs.get("class", "") or ""),
        "package": str(attrs.get("package", "") or ""),
        "clickable": str(attrs.get("clickable", "")).lower() == "true",
        "enabled": str(attrs.get("enabled", "true")).lower() != "false",
        "focusable": str(attrs.get("focusable", "")).lower() == "true",
        "password": str(attrs.get("password", "")).lower() == "true",
        "bounds": [x1, y1, x2, y2],
        "x": (x1 + x2) // 2,
        "y": (y1 + y2) // 2,
    }


def _label(node: dict) -> str:
    return " ".join(
        part for part in (node.get("text", ""), node.get("content_desc", "")) if part
    ).strip()


def _key(node: dict) -> str:
    return "|".join(
        (
            node.get("package", ""),
            node.get("class", ""),
            node.get("resource_id", ""),
            node.get("text", ""),
            node.get("content_desc", ""),
            ",".join(str(item) for item in node.get("bounds", [])),
        )
    )


def screen_signature(nodes: Sequence[dict], package: str = "") -> str:
    parts = []
    for node in nodes:
        if not node.get("clickable"):
            continue
        parts.append(
            "|".join(
                (
                    node.get("class", ""),
                    node.get("resource_id", ""),
                    node.get("text", ""),
                    node.get("content_desc", ""),
                    str(node.get("bounds", "")),
                )
            )
        )
    digest = hashlib.sha1("\n".join(sorted(parts)).encode("utf-8", "replace")).hexdigest()
    return f"{package}:{digest}"


def _is_interactive(node: dict, package: str) -> bool:
    if not node.get("clickable") or not node.get("enabled"):
        return False
    x1, y1, x2, y2 = node.get("bounds") or (0, 0, 0, 0)
    if x2 - x1 < 2 or y2 - y1 < 2:
        return False
    node_package = str(node.get("package", "") or "")
    if node_package in _SYSTEM_PACKAGES or (package and node_package and node_package != package):
        return False
    class_name = str(node.get("class", "")).lower()
    if not class_name:
        return False
    if not any(token in class_name for token in _INTERACTIVE_CLASSES):
        return False
    label = _label(node)
    if not label and any(token in class_name for token in _LAYOUT_CLASSES):
        return False
    if node.get("password"):
        return False
    return True


def _parse_list(value: str) -> List[str]:
    return [item.strip().lower() for item in str(value or "").replace(";", ",").split(",") if item.strip()]


def _denied(label: str, deny: str, allow: str, allow_destructive: bool) -> Tuple[bool, str]:
    lowered = label.lower()
    allow_list = _parse_list(allow)
    if any(item in lowered for item in allow_list):
        return False, ""
    custom = _parse_list(deny)
    for item in custom:
        if item in lowered:
            return True, f"deny_text:{item}"
    for item in NAVIGATION_DENY:
        if item in lowered:
            return True, f"navigation:{item}"
    if allow_destructive:
        return False, ""
    for item in DEFAULT_DENY:
        if item.lower() in lowered:
            return True, f"destructive:{item}"
    return False, ""


def plan_actions(
    nodes: Sequence[dict],
    package: str = "",
    deny_text: str = "",
    allow_text: str = "",
    allow_destructive: bool = False,
    limit: int = 4,
) -> List[dict]:
    """Choose a bounded set of non-destructive clickable nodes."""
    candidates: List[dict] = []
    seen = set()
    for node in nodes:
        if not _is_interactive(node, package):
            continue
        label = _label(node)
        key = _key(node)
        if key in seen:
            continue
        seen.add(key)
        blocked, reason = _denied(label, deny_text, allow_text, allow_destructive)
        if blocked:
            candidates.append({**node, "label": label, "_blocked": reason})
            continue
        class_name = str(node.get("class", "")).lower()
        if not label and class_name.endswith(("edittext", "checkbox", "switch")):
            continue
        candidates.append({**node, "label": label, "_blocked": ""})
    allowed = [item for item in candidates if not item.get("_blocked")]
    blocked = [item for item in candidates if item.get("_blocked")]

    def priority(item: dict) -> Tuple[int, str]:
        label = (item.get("label", "") + " " + item.get("resource_id", "")).lower()
        score = 5
        for index, words in enumerate(_PRIORITY):
            if any(word.lower() in label for word in words):
                score = index
                break
        return score, label

    allowed.sort(key=priority)
    result = allowed[: max(1, min(int(limit or 4), 20))]
    for item in result:
        item.pop("_blocked", None)
    for item in blocked:
        item.pop("_blocked", None)
    return result + [{"skipped": True, **item} for item in blocked[:20]]


def _capture_cursor(session: Any) -> int:
    capture = getattr(session, "capture", None)
    if capture is None:
        return 0
    try:
        return int(getattr(capture, "cursor", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _events_between(session: Any, start: int, limit: int = 50) -> List[dict]:
    capture = getattr(session, "capture", None)
    if capture is None:
        return []
    try:
        result = capture.poll(start, limit)
    except Exception:
        return []
    events = result.get("events", []) if isinstance(result, dict) else []
    return [
        {
            "id": item.get("id", 0),
            "method": item.get("method", ""),
            "url": item.get("url", ""),
            "host": item.get("host", ""),
            "status": item.get("status", 0),
        }
        for item in events[:limit]
    ]


def _tap(session: Any, node: dict) -> None:
    session.ui_tap(int(node.get("x", 0)), int(node.get("y", 0)))


def _back(session: Any) -> None:
    shell = getattr(session, "shell", None)
    if shell is not None:
        shell("input keyevent KEYCODE_BACK", timeout=20)


def _relaunch(session: Any, package: str) -> None:
    launch = getattr(session, "launch_app", None)
    if launch is not None and package:
        launch(package)


def _nodes_have_package(nodes: Sequence[dict], package: str) -> bool:
    if not package:
        return True
    return any(str(node.get("package", "") or "") == package for node in nodes)


def crawl_ui(
    session: Any,
    package: str,
    max_actions: int = 20,
    settle_seconds: float = 1.2,
    max_scrolls: int = 2,
    max_screens: int = 12,
    max_actions_per_screen: int = 4,
    allow_destructive: bool = False,
    allow_text: str = "",
    deny_text: str = "",
) -> Dict[str, Any]:
    """Tap visible feature points, wait for API traffic and return attribution."""
    package = str(package or "").strip()
    if not package:
        raise ValueError("package 不能为空")
    max_actions = max(0, min(int(max_actions or 0), 100))
    settle = max(0.0, min(float(settle_seconds or 0), 10.0))
    max_scrolls = max(0, min(int(max_scrolls or 0), 10))
    max_screens = max(1, min(int(max_screens or 1), 50))
    per_screen = max(1, min(int(max_actions_per_screen or 4), 12))
    result: Dict[str, Any] = {
        "ok": True,
        "package": package,
        "actions": [],
        "screens": [],
        "skipped": [],
        "truncated": False,
        "limitations": [
            "基于 uiautomator 可见节点；WebView/Flutter/游戏/自定义绘制界面可能只有少量节点",
            "不填写输入框、不勾选协议、不自动授权权限；登录后或表单流程需人工/脚本补充",
        ],
    }
    attempted: Dict[str, set] = {}
    seen_screens = set()
    scrolled = set()
    actions_done = 0
    try:
        first = read_ui_xml(session)
        initial_nodes = parse_ui_nodes(first["xml"])
    except Exception as exc:
        result["ok"] = False
        result["error"] = str(exc)
        return result

    while actions_done < max_actions and len(seen_screens) < max_screens:
        try:
            dumped = read_ui_xml(session)
        except Exception as exc:
            result["errors"] = [str(exc)]
            break
        nodes = parse_ui_nodes(dumped["xml"])
        if not nodes:
            result["limitations"].append("UI dump 为空或无法解析")
            break
        if not _nodes_have_package(nodes, package):
            result["limitations"].append("当前前台不是目标包，已尝试重新启动")
            try:
                _relaunch(session, package)
                time.sleep(settle)
            except Exception:
                pass
            break
        signature = screen_signature(nodes, package)
        is_new = signature not in seen_screens
        if is_new:
            seen_screens.add(signature)
            labels = [_label(node) for node in nodes if node.get("clickable") and _label(node)]
            result["screens"].append(
                {
                    "signature": signature,
                    "package": package,
                    "nodes": len(nodes),
                    "clickable": sum(1 for node in nodes if node.get("clickable")),
                    "labels": labels[:30],
                    "source": "initial" if len(seen_screens) == 1 else "navigation",
                }
            )
        attempted.setdefault(signature, set())
        planned = plan_actions(
            nodes,
            package,
            deny_text=deny_text,
            allow_text=allow_text,
            allow_destructive=allow_destructive,
            limit=max(per_screen, 20),
        )
        for item in planned:
            if item.get("skipped"):
                result["skipped"].append(
                    {
                        "text": item.get("text", ""),
                        "content_desc": item.get("content_desc", ""),
                        "resource_id": item.get("resource_id", ""),
                        "bounds": item.get("bounds", []),
                        "reason": "denylist_or_navigation",
                    }
                )
        runnable = [item for item in planned if not item.get("skipped")]
        # Attempt each node at most once per screen; plan_actions returns the
        # whole ordered candidate list so later batches are not starved.
        fresh = []
        used = set()
        for item in runnable:
            key = _key(item)
            if key in used or key in attempted.get(signature, set()):
                continue
            used.add(key)
            fresh.append(item)
        if not fresh:
            if signature not in scrolled and max_scrolls > 0:
                scrolled.add(signature)
                xs = [node["bounds"][2] for node in nodes if node.get("bounds", [0, 0, 0, 0])[2] > 0]
                ys = [node["bounds"][3] for node in nodes if node.get("bounds", [0, 0, 0, 0])[3] > 0]
                width = max(xs) if xs else 1080
                height = max(ys) if ys else 1920
                try:
                    session.ui_swipe(width // 2, int(height * 0.75), width // 2, int(height * 0.3), 300)
                    time.sleep(settle)
                    continue
                except Exception as exc:
                    result.setdefault("errors", []).append(f"滑动失败: {exc}")
            break
        for item in fresh[:per_screen]:
            if actions_done >= max_actions:
                result["truncated"] = True
                break
            before = _capture_cursor(session)
            action = {
                "index": actions_done + 1,
                "text": item.get("text", ""),
                "content_desc": item.get("content_desc", ""),
                "resource_id": item.get("resource_id", ""),
                "class": item.get("class", ""),
                "bounds": item.get("bounds", []),
                "x": item.get("x", 0),
                "y": item.get("y", 0),
                "screen_signature": signature,
                "before_cursor": before,
            }
            try:
                _tap(session, item)
                actions_done += 1
                attempted.setdefault(signature, set()).add(_key(item))
                time.sleep(settle)
                after_xml = read_ui_xml(session)
                after_nodes = parse_ui_nodes(after_xml["xml"])
                after_signature = screen_signature(after_nodes, package)
                events = _events_between(session, before)
                action.update(
                    {
                        "after_cursor": _capture_cursor(session),
                        "after_signature": after_signature,
                        "navigated": after_signature != signature,
                        "new_events": len(events),
                        "requests": events,
                        "outside_app": not _nodes_have_package(after_nodes, package) if after_nodes else False,
                    }
                )
                result["actions"].append(action)
                if after_signature not in seen_screens and after_nodes:
                    seen_screens.add(after_signature)
                    result["screens"].append(
                        {
                            "signature": after_signature,
                            "package": package,
                            "nodes": len(after_nodes),
                            "clickable": sum(1 for node in after_nodes if node.get("clickable")),
                            "labels": [
                                _label(node)
                                for node in after_nodes
                                if node.get("clickable") and _label(node)
                            ][:30],
                            "source": "navigation",
                        }
                    )
                navigated = bool(action.get("navigated"))
                outside = bool(action.get("outside_app"))
                if navigated or outside:
                    try:
                        _back(session)
                        time.sleep(min(settle, 0.8))
                    except Exception:
                        pass
            except Exception as exc:
                action["error"] = str(exc)
                result["actions"].append(action)
                result.setdefault("errors", []).append(f"点击失败: {exc}")
                # Mark the node attempted and count the action even on failure;
                # otherwise the next re-dump retries it forever.
                attempted.setdefault(signature, set()).add(_key(item))
                actions_done += 1
        # The next loop re-dumps; if Back left the app, the package guard relaunches/breaks.
    result["action_count"] = len(result["actions"])
    result["screen_count"] = len(result["screens"])
    result["request_count"] = sum(int(item.get("new_events", 0)) for item in result["actions"])
    return result
