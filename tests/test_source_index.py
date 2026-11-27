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



def test_read_large_file_reports_real_total_lines(tmp_path):
    package = "com.example.large"
    sources = tmp_path / package / "jadx" / "sources"
    sources.mkdir(parents=True)
    target = sources / "Large.java"
    lines = [f"class Large {{ // line {i}\n" for i in range(1, 301)]
    target.write_text("".join(lines), encoding="utf-8")
    index = SourceIndex(str(tmp_path))
    result = index.read(package, "Large.java", 220, 230, max_bytes=1024)
    assert result["total_lines"] == 300
    assert result["start_line"] == 220
    assert result["end_line"] == 230
    assert result["truncated"] is False
    assert result["has_more"] is True
    assert "line 220" in result["content"]
    assert result["content"].count("\n") == 11


def test_read_reports_no_more_lines_at_eof(tmp_path):
    package = "com.example.eof"
    sources = tmp_path / package / "jadx" / "sources"
    sources.mkdir(parents=True)
    (sources / "Small.java").write_text("class Small {\n}\n", encoding="utf-8")
    index = SourceIndex(str(tmp_path))

    whole = index.read(package, "Small.java")
    assert whole["total_lines"] == 2
    assert whole["has_more"] is False

    beyond = index.read(package, "Small.java", 3, 10**6)
    assert beyond["content"] == ""
    assert beyond["has_more"] is False
    assert beyond["truncated"] is False


def test_read_capped_oversize_line_returns_text(tmp_path):
    package = "com.example.minified"
    sources = tmp_path / package / "jadx" / "sources"
    sources.mkdir(parents=True)
    (sources / "Minified.java").write_text("var a=" + "x" * 5000 + ";\nshort;\n", encoding="utf-8")
    index = SourceIndex(str(tmp_path))

    result = index.read(package, "Minified.java", 1, 0, max_bytes=1024)
    assert result["truncated"] is True
    assert result["has_more"] is True
    assert result["end_line"] == 0
    assert 0 < len(result["content"].encode("utf-8")) <= 1024
    assert result["content"].startswith("var a=x")


def test_read_rejects_reversed_line_range(tmp_path):
    name, _ = _make_package(str(tmp_path))
    index = SourceIndex(str(tmp_path))
    with pytest.raises(SourceIndexError):
        index.read(name, "com/example/demo/MainActivity.java", 4, 2)
