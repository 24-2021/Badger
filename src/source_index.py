"""Safe, read-only access to decompiled sources for MCP clients.

The AI auditor gets a narrow view of ``analysis/<package>/jadx/sources``:
listing, line-ranged reads, regex search and pre-computed findings.  Every
path is resolved and checked against the package root, so an MCP call cannot
escape into the rest of the filesystem.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
from typing import Dict, List, Optional

MAX_READ_BYTES = 2 * 1024 * 1024
MAX_SEARCH_FILE_BYTES = 2 * 1024 * 1024
MAX_RESULTS = 2000


class SourceIndexError(Exception):
    """Invalid package/path or unreadable source file."""


def _inside(root: str, target: str) -> bool:
    try:
        return os.path.commonpath([root, target]) == root
    except ValueError:
        return False


class SourceIndex:
    def __init__(self, analysis_dir: str):
        self.analysis_dir = os.path.realpath(analysis_dir)

    # ── package roots ────────────────────────────────────────────────

    def _package_dir(self, package: str) -> str:
        name = (package or "").strip()
        if not name or name in (".", "..") or os.path.isabs(name):
            raise SourceIndexError("包名不合法")
        if os.sep in name or "/" in name or "\\" in name:
            raise SourceIndexError("包名不能包含路径分隔符")
        target = os.path.realpath(os.path.join(self.analysis_dir, name))
        if not _inside(self.analysis_dir, target) or target == self.analysis_dir:
            raise SourceIndexError("包名越界")
        if not os.path.isdir(target):
            raise SourceIndexError(f"分析目录不存在: {name}")
        return target

    def _sources_root(self, package: str) -> str:
        package_dir = self._package_dir(package)
        root = os.path.join(package_dir, "jadx", "sources")
        if not os.path.isdir(root):
            raise SourceIndexError(f"未找到反编译源码: {package}/jadx/sources")
        root = os.path.realpath(root)
        if not _inside(package_dir, root):
            raise SourceIndexError("源码目录越界")
        return root

    def packages(self) -> Dict[str, object]:
        items: List[Dict[str, object]] = []
        try:
            names = sorted(os.listdir(self.analysis_dir))
        except OSError as exc:
            raise SourceIndexError(f"无法读取分析目录: {exc}") from exc
        for name in names:
            package_dir = os.path.join(self.analysis_dir, name)
            if not os.path.isdir(package_dir) or name.startswith((".", "_")):
                continue
            root = os.path.join(package_dir, "jadx", "sources")
            if not os.path.isdir(root):
                continue
            count = 0
            for _base, _dirs, files in os.walk(root):
                count += sum(1 for item in files if item.endswith(".java"))
            items.append(
                {
                    "package": name,
                    "root": os.path.relpath(root, self.analysis_dir).replace("\\", "/"),
                    "java_files": count,
                    "has_findings": os.path.isfile(os.path.join(package_dir, "findings.json")),
                }
            )
        return {"analysis_dir": self.analysis_dir, "packages": items, "count": len(items)}

    # ── listing ─────────────────────────────────────────────────────

    def files(self, package: str, pattern: str = "*.java", limit: int = 2000) -> Dict[str, object]:
        root = self._sources_root(package)
        limit = max(1, min(int(limit), MAX_RESULTS))
        pattern = (pattern or "*.java").strip()
        found: List[Dict[str, object]] = []
        total = 0
        for base, dirs, names in os.walk(root):
            dirs[:] = [item for item in dirs if item != "__pycache__"]
            for name in names:
                relative = os.path.relpath(os.path.join(base, name), root).replace("\\", "/")
                if not fnmatch.fnmatch(relative, pattern) and not fnmatch.fnmatch(name, pattern):
                    continue
                total += 1
                if len(found) < limit:
                    path = os.path.join(base, name)
                    found.append(
                        {
                            "path": relative,
                            "size": os.path.getsize(path),
                            "ext": os.path.splitext(name)[1].lower(),
                        }
                    )
        return {
            "package": package,
            "pattern": pattern,
            "root": os.path.relpath(root, self.analysis_dir).replace("\\", "/"),
            "files": found,
            "total": total,
            "truncated": total > len(found),
        }

    # ── reading ─────────────────────────────────────────────────────

    def _resolve_file(self, package: str, path: str) -> str:
        root = self._sources_root(package)
        relative = (path or "").strip().replace("\\", "/")
        if not relative or relative.startswith("/"):
            raise SourceIndexError("源码路径不合法")
        target = os.path.realpath(os.path.join(root, relative))
        if not _inside(root, target) or target == root:
            raise SourceIndexError("源码路径越界")
        if not os.path.isfile(target):
            raise SourceIndexError(f"文件不存在: {relative}")
        return target

    def read(
        self,
        package: str,
        path: str,
        start_line: int = 1,
        end_line: int = 0,
        max_bytes: int = MAX_READ_BYTES,
    ) -> Dict[str, object]:
        target = self._resolve_file(package, path)
        max_bytes = max(1024, min(int(max_bytes), MAX_READ_BYTES))
        size = os.path.getsize(target)
        start = max(1, int(start_line))
        requested_end = int(end_line) if int(end_line) > 0 else 0
        if requested_end:
            end = max(start, requested_end)
            used = 0
            selected: List[str] = []
            total_lines = 0
            with open(target, "r", encoding="utf-8", errors="replace") as handle:
                for number, line in enumerate(handle, 1):
                    total_lines = number
                    if number < start or number > end:
                        continue
                    encoded = len(line.encode("utf-8"))
                    if used + encoded > max_bytes:
                        break
                    selected.append(line)
                    used += encoded
            truncated = used >= max_bytes or end < requested_end
            content = "".join(selected)
            return {
                "package": package,
                "path": path.replace("\\", "/"),
                "start_line": start,
                "end_line": min(end, total_lines),
                "total_lines": total_lines,
                "bytes": size,
                "truncated": truncated,
                "has_more": truncated or end < total_lines,
                "content": content,
            }
        with open(target, "rb") as handle:
            raw = handle.read(max_bytes + 1)
        truncated = len(raw) > max_bytes
        if truncated:
            raw = raw[:max_bytes]
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines(keepends=True)
        total_lines = len(text.splitlines())
        end = min(total_lines, max(start, total_lines))
        content = "".join(lines[start - 1 : end]) if lines else ""
        return {
            "package": package,
            "path": path.replace("\\", "/"),
            "start_line": start,
            "end_line": end,
            "total_lines": total_lines,
            "bytes": size,
            "truncated": truncated,
            "has_more": truncated or end < total_lines,
            "content": content,
        }

    # ── search ──────────────────────────────────────────────────────

    def search(
        self,
        package: str,
        pattern: str,
        glob: str = "*.java",
        max_results: int = 100,
        context: int = 2,
    ) -> Dict[str, object]:
        root = self._sources_root(package)
        expression = (pattern or "").strip()
        if not expression:
            raise SourceIndexError("搜索表达式为空")
        try:
            regex = re.compile(expression)
        except re.error as exc:
            raise SourceIndexError(f"正则表达式无效: {exc}") from exc
        max_results = max(1, min(int(max_results), MAX_RESULTS))
        context = max(0, min(int(context), 10))
        matches: List[Dict[str, object]] = []
        total = 0
        capped = False
        for base, _dirs, names in os.walk(root):
            for name in sorted(names):
                relative = os.path.relpath(os.path.join(base, name), root).replace("\\", "/")
                if not fnmatch.fnmatch(relative, glob) and not fnmatch.fnmatch(name, glob):
                    continue
                path = os.path.join(base, name)
                try:
                    if os.path.getsize(path) > MAX_SEARCH_FILE_BYTES:
                        continue
                    with open(path, "r", encoding="utf-8", errors="replace") as handle:
                        lines = handle.read().splitlines()
                except OSError:
                    continue
                for index, line in enumerate(lines):
                    if not regex.search(line):
                        continue
                    total += 1
                    if len(matches) >= max_results:
                        continue
                    before = max(0, index - context)
                    after = min(len(lines), index + context + 1)
                    matches.append(
                        {
                            "path": relative,
                            "line": index + 1,
                            "text": line.strip()[:500],
                            "context": "\n".join(lines[before:after])[:4000],
                        }
                    )
                if total >= max_results * 10:
                    capped = True
                    break
            if capped:
                break
        return {
            "package": package,
            "pattern": expression,
            "glob": glob,
            "matches": matches,
            "total": total,
            "truncated": total > len(matches),
        }

    # ── findings ────────────────────────────────────────────────────

    def findings(self, package: str, limit: int = 500) -> Dict[str, object]:
        package_dir = self._package_dir(package)
        path = os.path.join(package_dir, "findings.json")
        if not os.path.isfile(path):
            return {"package": package, "findings": [], "total": 0, "path": ""}
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError) as exc:
            raise SourceIndexError(f"findings.json 读取失败: {exc}") from exc
        items = data if isinstance(data, list) else data.get("findings", [])
        if not isinstance(items, list):
            items = []
        limit = max(1, min(int(limit), MAX_RESULTS))
        return {
            "package": package,
            "path": os.path.relpath(path, self.analysis_dir).replace("\\", "/"),
            "findings": items[:limit],
            "total": len(items),
            "truncated": len(items) > limit,
        }
