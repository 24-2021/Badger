"""Tests for the read-only decompiled-source index used by MCP."""

from __future__ import annotations

import json
import os

import pytest

from src.source_index import SourceIndex, SourceIndexError


def _make_package(root, name="com.example.demo"):
    package = os.path.join(root, name)
    sources = os.path.join(package, "jadx", "sources", "com", "example", "demo")
    os.makedirs(sources)
    with open(os.path.join(sources, "MainActivity.java"), "w", encoding="utf-8") as handle:
        handle.write(
            "package com.example.demo;\n"
            "public class MainActivity {\n"
            "    private static final String API = \"https://api.example.com/v1\";\n"
            "    void login() {}\n"
            "}\n"
        )
    with open(os.path.join(sources, "Network.java"), "w", encoding="utf-8") as handle:
        handle.write(
            "package com.example.demo;\n"
            "class Network {\n"
            "    String base = \"https://api.example.com/v1\";\n"
            "    void send() {}\n"
            "}\n"
        )
    with open(os.path.join(package, "findings.json"), "w", encoding="utf-8") as handle:
        json.dump([{"type": "url", "value": "https://api.example.com/v1"}], handle)
    return name, sources


def test_packages_and_files(tmp_path):
    name, _ = _make_package(str(tmp_path))
    index = SourceIndex(str(tmp_path))
    packages = index.packages()
    assert packages["count"] == 1
    assert packages["packages"][0]["package"] == name
    assert packages["packages"][0]["java_files"] == 2
    listing = index.files(name)
    assert listing["total"] == 2
    assert {item["path"] for item in listing["files"]} == {
        "com/example/demo/MainActivity.java",
        "com/example/demo/Network.java",
    }


def test_read_line_range_and_limits(tmp_path):
    name, _ = _make_package(str(tmp_path))
    index = SourceIndex(str(tmp_path))
    result = index.read(name, "com/example/demo/MainActivity.java", 3, 3)
    assert "api.example.com" in result["content"]
    assert result["start_line"] == 3 and result["end_line"] == 3
    assert result["total_lines"] == 5
    with pytest.raises(SourceIndexError):
        index.read(name, "../../../../etc/passwd")


def test_search_with_context(tmp_path):
    name, _ = _make_package(str(tmp_path))
    index = SourceIndex(str(tmp_path))
    result = index.search(name, r"https://api\.example\.com", max_results=10, context=1)
    assert result["total"] == 2
    paths = {match["path"] for match in result["matches"]}
    assert paths == {
        "com/example/demo/MainActivity.java",
        "com/example/demo/Network.java",
    }
    assert "class Network" in result["matches"][1]["context"]


def test_findings_and_bad_package(tmp_path):
    name, _ = _make_package(str(tmp_path))
    index = SourceIndex(str(tmp_path))
    findings = index.findings(name)
    assert findings["total"] == 1
    assert findings["findings"][0]["type"] == "url"
    with pytest.raises(SourceIndexError):
        SourceIndex(str(tmp_path)).files("../outside")
    with pytest.raises(SourceIndexError):
        SourceIndex(str(tmp_path)).files("missing-package")
