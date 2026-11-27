import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.apk_analysis import (
    AnalysisResult,
    Rule,
    analyze,
    compile_rules,
    decompile,
    decompile_inputs,
    detect_jadx,
    export_html,
    export_json,
    export_source_tree,
    load_custom_rules,
    merge_java_sources,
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


def test_decompile_inputs_passes_multiple_dex_and_no_res(tmp_path, monkeypatch):
    out = tmp_path / "out"
    commands = []

    class Result:
        returncode = 0
        stdout = b""

    def fake_run(command, **_kwargs):
        commands.append(command)
        source = out / "sources" / "com" / "example"
        source.mkdir(parents=True, exist_ok=True)
        (source / f"Input{len(commands)}.java").write_text("class Input {}\n", encoding="utf-8")
        return Result()

    monkeypatch.setattr("src.apk_analysis.detect_jadx", lambda _path: "jadx")
    monkeypatch.setattr("src.apk_analysis.subprocess.run", fake_run)
    first = str(tmp_path / "one.dex")
    second = str(tmp_path / "two.dex")
    assert decompile_inputs([first, second], str(out), "", lambda _message: None, no_res=True)
    assert len(commands) == 1
    assert "--no-res" in commands[0]
    assert os.path.abspath(first) in commands[0]
    assert os.path.abspath(second) in commands[0]


def test_decompile_inputs_splits_long_windows_commands(tmp_path, monkeypatch):
    out = tmp_path / "out"
    batches = []

    class Result:
        returncode = 0
        stdout = b""

    def fake_run(command, **_kwargs):
        batches.append(command)
        source = out / "sources" / "com" / "example"
        source.mkdir(parents=True, exist_ok=True)
        (source / f"Batch{len(batches)}.java").write_text("class Batch {}\n", encoding="utf-8")
        return Result()

    monkeypatch.setattr("src.apk_analysis.detect_jadx", lambda _path: "jadx")
    monkeypatch.setattr("src.apk_analysis.subprocess.run", fake_run)
    inputs = [str(tmp_path / f"dump_{index}.dex") for index in range(25)]
    assert decompile_inputs(inputs, str(out), "", lambda _message: None)
    assert len(batches) == 2
    assert len(batches[0]) > len(batches[1])


def test_merge_java_sources_prefers_runtime_dump(tmp_path):
    base = tmp_path / "base"
    dump = tmp_path / "dump"
    base_java = base / "sources" / "com" / "example"
    dump_java = dump / "sources" / "com" / "example"
    base_java.mkdir(parents=True)
    dump_java.mkdir(parents=True)
    (base_java / "Shared.java").write_text("class Shared { int base; }\n", encoding="utf-8")
    (dump_java / "Shared.java").write_text("class Shared { int runtime; }\n", encoding="utf-8")
    (base_java / "Same.java").write_text("class Same {}\n", encoding="utf-8")
    (dump_java / "Same.java").write_text("class Same {}\n", encoding="utf-8")
    (dump_java / "Packed.java").write_text("class Packed {}\n", encoding="utf-8")
    (base / "resources").mkdir()

    stats = merge_java_sources(str(dump), str(base))

    assert stats == {"total": 3, "added": 1, "overwritten": 1, "unchanged": 1}
    assert (base_java / "Shared.java").read_text(encoding="utf-8") == "class Shared { int runtime; }\n"
    assert (base_java / "Packed.java").is_file()
    assert (base / "resources").is_dir()


def test_analyze_decompiles_and_merges_dumped_dex(tmp_path, monkeypatch):
    work = tmp_path / "work"
    dump = work / "dex_dump"
    dump.mkdir(parents=True)
    dumped = dump / "badger_001.dex"
    dumped.write_bytes(b"dex\n035\x00" + b"\x00" * 0x70 + b"AKIAABCDEFGHIJKLMNOP")

    def fake_decompile(_apk, output_dir, _jadx, _log, **_kwargs):
        source = Path(output_dir) / "sources" / "com" / "example"
        source.mkdir(parents=True, exist_ok=True)
        (source / "Base.java").write_text("class Base { int base; }\n", encoding="utf-8")
        return True

    def fake_decompile_inputs(inputs, output_dir, _jadx, _log, **_kwargs):
        assert inputs == [str(dumped)]
        source = Path(output_dir) / "sources" / "com" / "example"
        source.mkdir(parents=True, exist_ok=True)
        (source / "Base.java").write_text("class Base { int runtime; }\n", encoding="utf-8")
        (source / "Packed.java").write_text("class Packed {}\n", encoding="utf-8")
        return True

    monkeypatch.setattr("src.apk_analysis.decompile", fake_decompile)
    monkeypatch.setattr("src.apk_analysis.decompile_inputs", fake_decompile_inputs)
    logs = []
    result = analyze(
        "com.example.app",
        [str(tmp_path / "base.apk")],
        str(work),
        use_jadx=True,
        log=logs.append,
    )

    assert result.decompiled_dir == str(work / "jadx")
    assert result.dumped_decompiled_dir == str(work / "jadx_dex")
    assert result.dumped_java_files == 2
    assert result.merged_java_files == 1
    assert result.overwritten_java_files == 1
    assert (work / "jadx" / "sources" / "com" / "example" / "Base.java").read_text(
        encoding="utf-8"
    ) == "class Base { int runtime; }\n"
    assert (work / "jadx" / "sources" / "com" / "example" / "Packed.java").is_file()
    assert any("合并脱壳源码" in line for line in logs)


def test_analyze_without_dumps_keeps_base_only(tmp_path, monkeypatch):
    work = tmp_path / "work"

    def fake_decompile(_apk, output_dir, _jadx, _log, **_kwargs):
        source = Path(output_dir) / "sources" / "com" / "example"
        source.mkdir(parents=True, exist_ok=True)
        (source / "Base.java").write_text("class Base {}\n", encoding="utf-8")
        return True

    monkeypatch.setattr("src.apk_analysis.decompile", fake_decompile)
    result = analyze(
        "com.example.app",
        [str(tmp_path / "base.apk")],
        str(work),
        use_jadx=True,
    )

    assert result.decompiled_dir == str(work / "jadx")
    assert result.dumped_decompiled_dir == ""
    assert result.merged_java_files == 0
    assert result.overwritten_java_files == 0
    assert not (work / "jadx_dex").exists()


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


def test_scan_text_skips_placeholders_and_fake_jwt():
    text = (
        'password = "YOUR_TOKEN"\n'
        'api_key: "xxxxxxxx"\n'
        'token = "changeme"\n'
        'auth = "Bearer YOUR_ACCESS_TOKEN_1234567890"\n'
        'jwt = "eyJub3RhanNvbg.eyJzdWIiOiIxIn0.abcdefgh"\n'
    )
    rules = {finding.rule for finding in scan_text(text, "Config.java", compile_rules())}
    assert "硬编码密码/密钥" not in rules
    assert "Bearer Token" not in rules
    assert "JWT" not in rules

    real = scan_text(
        'auth = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh"\n',
        "Config.java",
        compile_rules(),
    )
    rules = {finding.rule for finding in real}
    assert "Bearer Token" in rules and "JWT" in rules


def test_scan_text_detects_new_leak_rules():
    text = (
        'gh = "ghp_' + "A" * 36 + '"\n'
        'slack = "xoxb-123456789012-abcdefgh"\n'
        'stripe = "sk_live_' + "a" * 24 + '"\n'
        'sendgrid = "SG.' + "b" * 22 + "." + "c" * 43 + '"\n'
        'ding = "https://oapi.dingtalk.com/robot/send?access_token=' + "d" * 32 + '"\n'
        'wecom = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=' + "e" * 32 + '"\n'
        'ftp = "ftp://admin:s3cret@files.example.com/data"\n'
        'sign = sign_key = "8f3a9b2c7d1e" ==\n'
        'aws = aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\n'
    )
    rules = {finding.rule for finding in scan_text(text, "Leaks.java", compile_rules())}
    for name in (
        "GitHub Token",
        "Slack Token",
        "Stripe Key",
        "SendGrid Key",
        "钉钉机器人",
        "企业微信 Webhook",
        "URL 内嵌凭据",
        "签名密钥",
        "AWS Secret Key",
    ):
        assert name in rules, name


def test_scan_text_splits_private_and_public_ip_and_phones():
    text = (
        'a = "10.1.2.3"\n'
        'b = "192.168.1.5"\n'
        'c = "9.9.9.9"\n'
        'd = "13812345678"\n'
        'e = "13800138000"\n'
    )
    findings = scan_text(text, "Net.java", compile_rules())
    by_rule = {}
    for finding in findings:
        by_rule.setdefault(finding.rule, []).append(finding.match)
    assert sorted(by_rule.get("内网地址", [])) == ["10.1.2.3", "192.168.1.5"]
    assert by_rule.get("IPv4") == ["9.9.9.9"]
    assert by_rule.get("中国手机号") == ["13812345678"]


def test_scan_text_ignores_library_and_schema_urls():
    text = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '<svg xmlns="https://www.w3.org/2000/svg"/>\n'
        'see = "https://github.com/square/okhttp"\n'
        'api = "https://api.example.com/v1/users"\n'
    )
    urls = [f.match for f in scan_text(text, "Layout.xml", compile_rules()) if f.rule == "URL"]
    assert urls == ["https://api.example.com/v1/users"]


def test_analyze_dedupes_repeated_url_across_files(tmp_path):
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("classes.dex", b"\x00https://api.example.com/v1/users\x00")
        archive.writestr("assets/config.json", '{"url": "https://api.example.com/v1/users"}')
    result = analyze(
        "com.example.app",
        [str(apk)],
        str(tmp_path / "work"),
        use_jadx=False,
    )
    urls = [finding for finding in result.findings if finding.rule == "URL"]
    assert len(urls) == 1
    assert urls[0].match == "https://api.example.com/v1/users"
