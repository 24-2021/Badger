import json
import os
import sys
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.apk_analysis import (
    AnalysisResult,
    Rule,
    analyze,
    compile_rules,
    decompile,
    detect_jadx,
    export_html,
    export_json,
    export_source_tree,
    load_custom_rules,
    scan_apk,
    scan_dex_directory,
    scan_text,
)


def test_scan_text_finds_builtin_secrets():
    text = (
        "aws = 'AKIAABCDEFGHIJKLMNOP'\n"
        "api = 'https://api.example.com/v1/users'\n"
        "password = 'super-secret-value'\n"
        "ip = 10.0.2.2\n"
    )
    findings = scan_text(text, "Config.java", compile_rules())
    rules = {finding.rule for finding in findings}
    assert "AWS AccessKey" in rules
    assert "URL" in rules
    assert "硬编码密码/密钥" in rules
    aws = next(finding for finding in findings if finding.rule == "AWS AccessKey")
    assert aws.file == "Config.java"
    assert aws.line == 1
    assert aws.severity == "critical"


def test_scan_apk_reads_dex_and_assets(tmp_path):
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("classes.dex", b"\x00\x01AKIAABCDEFGHIJKLMNOP\x02")
        archive.writestr("assets/config.json", '{"url": "https://internal.example.com/api"}')
        archive.writestr("res/drawable/icon.png", b"not scanned")

    findings, scanned, errors = scan_apk(str(apk), compile_rules())
    assert not errors
    assert scanned == 2
    assert {finding.rule for finding in findings} >= {"AWS AccessKey", "URL"}
    assert all(finding.file for finding in findings)


def test_custom_rules_and_exports(tmp_path):
    rules_file = tmp_path / "patterns.json"
    rules_file.write_text(
        json.dumps(
            {
                "内部域名": {
                    "regex": r"https://internal\.example\.com[^\s\"']*",
                    "severity": "high",
                    "description": "内部 API",
                }
            }
        ),
        encoding="utf-8",
    )
    custom = load_custom_rules(str(rules_file))
    assert len(custom) == 1
    assert isinstance(custom[0], Rule)
    assert custom[0].name == "内部域名"

    result = AnalysisResult(
        package="com.example.app",
        apk_files=["base.apk"],
        findings=scan_text("url=https://internal.example.com/x", "a.txt", compile_rules(custom)),
        scanned_files=1,
    )
    assert result.counts().get("high", 0) >= 1

    json_path = tmp_path / "out" / "findings.json"
    html_path = tmp_path / "out" / "report.html"
    export_json(result, str(json_path))
    export_html(result, str(html_path))
    assert json_path.is_file() and html_path.is_file()
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["package"] == "com.example.app"
    assert "<html" in html_path.read_text(encoding="utf-8").lower()


def test_analyze_falls_back_to_raw_apk(tmp_path):
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("classes.dex", b"LTAIABCDEFGHIJKLMNOP")
    logs = []
    result = analyze(
        "com.example.app",
        [str(apk)],
        str(tmp_path / "work"),
        use_jadx=False,
        log=logs.append,
    )
    assert result.package == "com.example.app"
    assert result.findings
    assert result.decompiled_dir == ""
    assert any("扫描原始 APK" in line for line in logs)


def test_detect_jadx_rejects_apk_file(tmp_path, monkeypatch):
    apk = tmp_path / "base.apk"
    apk.write_bytes(b"PK\x03\x04")
    monkeypatch.setattr("src.apk_analysis.shutil.which", lambda _name: None)
    assert detect_jadx(str(apk)) == ""


def test_decompile_accepts_partial_output(tmp_path, monkeypatch):
    out = tmp_path / "out"

    class Result:
        returncode = 3
        stdout = b"ERROR - finished with errors, count: 1\n"

    def fake_run(*_args, **_kwargs):
        source = out / "sources" / "com" / "example"
        source.mkdir(parents=True)
        (source / "Main.java").write_text("class Main {}\n", encoding="utf-8")
        return Result()

    monkeypatch.setattr("src.apk_analysis.detect_jadx", lambda _path: "jadx")
    monkeypatch.setattr("src.apk_analysis.subprocess.run", fake_run)
    logs = []
    assert decompile("base.apk", str(out), "", logs.append) is True
    assert any("部分成功" in line for line in logs)


def test_decompile_rejects_stale_output(tmp_path, monkeypatch):
    out = tmp_path / "out"
    source = out / "sources"
    source.mkdir(parents=True)
    stale = source / "Old.java"
    stale.write_text("class Old {}\n", encoding="utf-8")
    os.utime(stale, (1, 1))

    class Result:
        returncode = 3
        stdout = b"ERROR - finished with errors, count: 1\n"

    monkeypatch.setattr("src.apk_analysis.detect_jadx", lambda _path: "jadx")
    monkeypatch.setattr("src.apk_analysis.subprocess.run", lambda *a, **k: Result())
    logs = []
    assert decompile("base.apk", str(out), "", logs.append) is False
    assert not any("部分成功" in line for line in logs)


def test_export_source_tree_copies_complete_jadx_output(tmp_path):
    source = tmp_path / "jadx"
    java = source / "sources" / "com" / "example" / "Main.java"
    manifest = source / "resources" / "AndroidManifest.xml"
    java.parent.mkdir(parents=True)
    manifest.parent.mkdir(parents=True)
    java.write_text("class Main {}\n", encoding="utf-8")
    manifest.write_text("<manifest />\n", encoding="utf-8")
    destination = tmp_path / "saved" / "com.example-sources"

    stats = export_source_tree(str(source), str(destination))

    assert stats == {"files": 2, "java_files": 1, "bytes": java.stat().st_size + manifest.stat().st_size}
    assert (destination / "sources" / "com" / "example" / "Main.java").read_text(encoding="utf-8") == "class Main {}\n"
    assert (destination / "resources" / "AndroidManifest.xml").is_file()
    with pytest.raises(FileExistsError):
        export_source_tree(str(source), str(destination))
    with pytest.raises(ValueError):
        export_source_tree(str(source), str(source / "nested"))
    with pytest.raises(ValueError):
        export_source_tree(str(tmp_path / "missing"), str(tmp_path / "other"))


def test_scan_dex_directory_reads_runtime_dumps(tmp_path):
    dump = tmp_path / "dex_dump"
    dump.mkdir()
    payload = b"dex\n035\x00" + b"\x00" * 0x70 + b"AKIAABCDEFGHIJKLMNOP"
    (dump / "badger_001.dex").write_bytes(payload)
    (dump / "notes.txt").write_text("ignored", encoding="utf-8")

    findings, scanned, errors = scan_dex_directory(str(dump), compile_rules())

    assert scanned == 1
    assert not errors
    assert {finding.rule for finding in findings} >= {"AWS AccessKey"}
    assert findings[0].file == os.path.join("dex_dump", "badger_001.dex")


def test_analyze_accepts_dumped_dex_without_apk(tmp_path):
    work = tmp_path / "work"
    dump = work / "dex_dump"
    dump.mkdir(parents=True)
    (dump / "badger_001.dex").write_bytes(
        b"dex\n035\x00" + b"\x00" * 0x70 + b"AKIAABCDEFGHIJKLMNOP"
    )
    logs = []

    result = analyze(
        "com.example.app",
        [],
        str(work),
        use_jadx=False,
        log=logs.append,
    )

    assert result.apk_files == []
    assert result.dumped_dex_files == [str(dump / "badger_001.dex")]
    assert result.findings
    assert result.scanned_files == 1
    assert any("扫描运行时脱壳 DEX" in line for line in logs)


def test_analyze_reports_missing_apk_and_dumps(tmp_path):
    work = tmp_path / "empty"
    result = analyze("com.example.app", [], str(work), use_jadx=False)

    assert result.findings == []
    assert "没有 APK 或脱壳 DEX 可供分析" in result.errors
