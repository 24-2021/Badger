import json
import os
import struct
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.apk_analysis import analyze, export_json
from src.native_analysis import (
    audit_apk_native,
    audit_elf_bytes,
    audit_native_paths,
    scan_java_native_methods,
)


def _synthetic_elf(*, executable_stack=False, textrel=False):
    """Build a small ELF64/AArch64 shared object with dynamic symbols."""
    shstr = (
        b"\x00.text\x00.rodata\x00.dynstr\x00.dynsym\x00.dynamic\x00"
        b".note.gnu.property\x00.shstrtab\x00"
    )
    names = {
        name: shstr.index(name.encode())
        for name in (
            ".text", ".rodata", ".dynstr", ".dynsym", ".dynamic",
            ".note.gnu.property", ".shstrtab",
        )
    }
    dynstr = bytearray(b"\x00")

    def add(value):
        offset = len(dynstr)
        dynstr.extend(value.encode() + b"\x00")
        return offset

    jni = add("JNI_OnLoad")
    java = add("Java_com_example_Main_run")
    stack = add("__stack_chk_fail")
    system = add("system")
    libc = add("libc.so")
    soname = add("libfoo.so")
    text = b"__stack_chk_fail\x00Java_com_example_Main_run\x00" + b"A" * 32
    rodata = b"https://api.example.com/v1\x00frida\x00Friday\x00ptrace\x00/system/bin/su\x00"
    props = struct.pack("<II", 0xC0000000, 4) + struct.pack("<I", 3) + b"\x00" * 4
    note = struct.pack("<III", 4, len(props), 5) + b"GNU\x00" + props
    dynamic = bytearray()
    entries = [(1, libc), (14, soname), (30, 8), (0x6FFFFFFB, 1)]
    if textrel:
        entries.append((22, 0))
    entries.append((0, 0))
    for tag, value in entries:
        dynamic += struct.pack("<qQ", tag, value)

    header_size = 64
    phnum = 5
    data = bytearray(b"\x00" * (header_size + 56 * phnum))

    def section(name, sh_type, flags, content, link=0, info=0, align=1, entsize=0):
        offset = len(data)
        data.extend(content)
        return {
            "name": names[name], "type": sh_type, "flags": flags,
            "addr": offset, "off": offset, "size": len(content),
            "link": link, "info": info, "align": align, "entsize": entsize,
        }

    sections = [{"name": 0, "type": 0, "flags": 0, "addr": 0, "off": 0, "size": 0, "link": 0, "info": 0, "align": 0, "entsize": 0}]
    text_sec = section(".text", 1, 6, text)
    rodata_sec = section(".rodata", 1, 2, rodata)
    dynstr_sec = section(".dynstr", 3, 2, bytes(dynstr))
    sections.extend([text_sec, rodata_sec, dynstr_sec])

    symbols = bytearray(24)

    def sym(name, defined):
        return struct.pack(
            "<IBBHQQ", name, 0x12, 0, 1 if defined else 0,
            0x1000 if defined else 0, 4 if defined else 0,
        )

    symbols += sym(jni, True) + sym(java, True) + sym(stack, False) + sym(system, False)
    dynsym_sec = section(".dynsym", 11, 2, bytes(symbols), link=3, entsize=24)
    sections.append(dynsym_sec)
    dynamic_sec = section(".dynamic", 6, 3, bytes(dynamic), link=3, entsize=16)
    sections.append(dynamic_sec)
    note_sec = section(".note.gnu.property", 7, 2, note, align=4)
    sections.append(note_sec)
    shstr_sec = section(".shstrtab", 3, 0, shstr)
    sections.append(shstr_sec)

    shoff = len(data)
    for item in sections:
        data.extend(struct.pack(
            "<IIQQQQIIQQ", item["name"], item["type"], item["flags"],
            item["addr"], item["off"], item["size"], item["link"],
            item["info"], item["align"], item["entsize"],
        ))
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header += struct.pack(
        "<HHIQQQIHHHHHH", 3, 183, 1, 0, header_size, shoff, 0, 64, 56,
        phnum, 64, len(sections), sections.index(shstr_sec),
    )
    data[:64] = header
    stack_flags = 7 if executable_stack else 6
    programs = [
        (1, 5, text_sec["off"], text_sec["addr"], text_sec["size"]),
        (2, 6, dynamic_sec["off"], dynamic_sec["addr"], dynamic_sec["size"]),
        (0x6474E551, stack_flags, 0, 0, 0),
        (0x6474E552, 4, text_sec["off"], text_sec["addr"], text_sec["size"]),
        (0x6474E553, 4, note_sec["off"], note_sec["addr"], note_sec["size"]),
    ]
    for index, (p_type, flags, offset, vaddr, size) in enumerate(programs):
        struct.pack_into(
            "<IIQQQQQQ", data, header_size + index * 56,
            p_type, flags, offset, vaddr, vaddr, size, size, 8,
        )
    return bytes(data)


def _make_apk(path, so_data=None):
    with zipfile.ZipFile(path, "w") as archive:
        if so_data is not None:
            archive.writestr("lib/arm64-v8a/libfoo.so", so_data)


def test_audit_elf_extracts_security_symbols_strings():
    report = audit_elf_bytes(_synthetic_elf(), "lib/arm64-v8a/libfoo.so")

    assert report["ok"] is True
    assert report["arch"] == "aarch64"
    assert report["bits"] == 64
    assert report["abi"] == "arm64-v8a"
    assert report["security"] == {
        "nx": True, "relro": True, "bind_now": True, "full_relro": True,
        "textrel": False, "rwx_segments": False, "stack_canary": True,
        "fortify": False, "stripped": True, "bti": True, "pac": True,
    }
    assert report["dynamic"]["needed"] == ["libc.so"]
    assert report["dynamic"]["soname"] == "libfoo.so"
    assert set(report["symbols"]["jni_exports"]) == {"JNI_OnLoad", "Java_com_example_Main_run"}
    assert "system" in report["symbols"]["imports"]
    assert report["strings"]["urls"] == ["https://api.example.com/v1"]
    assert "ptrace" in report["strings"]["anti_debug"]
    assert all("Friday" not in item for item in report["strings"]["anti_debug"])
    rules = {item["rule"] for item in report["findings"]}
    assert "Native 危险函数导入" in rules
    assert "Native JNI 入口" in rules


def test_audit_elf_reports_hardening_findings():
    report = audit_elf_bytes(_synthetic_elf(executable_stack=True, textrel=True), "lib/x86/libbad.so")
    security = report["security"]
    assert security["nx"] is False
    assert security["textrel"] is True
    rules = {item["rule"] for item in report["findings"]}
    assert "Native 可执行栈" in rules
    assert "Native 文本重定位" in rules


def test_audit_apk_native_scans_zip_and_java_cross_layer(tmp_path):
    apk = tmp_path / "base.apk"
    _make_apk(apk, _synthetic_elf())
    sources = tmp_path / "sources" / "com" / "example"
    sources.mkdir(parents=True)
    (sources / "Main.java").write_text(
        "package com.example;\n"
        "public class Main {\n"
        "  static { System.loadLibrary(\"foo\"); }\n"
        "  public native String run();\n"
        "  public native void missing();\n"
        "}\n",
        encoding="utf-8",
    )

    java_info = scan_java_native_methods(str(tmp_path / "sources"), "com.example")
    assert java_info["methods"]
    assert java_info["libraries"] == ["foo"]

    report = audit_apk_native([str(apk)], sources_dir=str(tmp_path / "sources"), package="com.example")
    assert report["ok"] is True
    assert report["summary"]["libraries"] == 1
    assert report["java"]["resolved_count"] == 1
    assert report["java"]["unresolved_count"] == 1
    assert report["java"]["unresolved"][0]["method"] == "missing"
    assert any(item["rule"] == "Java native 方法未匹配 SO 导出" for item in report["findings"])


def test_audit_native_paths_accepts_individual_so(tmp_path):
    so = tmp_path / "libfoo.so"
    so.write_bytes(_synthetic_elf())
    report = audit_native_paths([str(so)], package="com.example")
    assert report["summary"]["libraries"] == 1
    assert report["libs"][0]["path"] == str(so)


def test_analyze_includes_native_findings_and_json(tmp_path):
    apk = tmp_path / "base.apk"
    _make_apk(apk, _synthetic_elf())
    work = tmp_path / "work"
    result = analyze("com.example", [str(apk)], str(work), use_jadx=False)

    assert result.native["summary"]["libraries"] == 1
    assert any(item.rule == "Native 危险函数导入" for item in result.findings)
    assert any(".so" in item.file for item in result.findings)
    json_path = work / "findings.json"
    export_json(result, str(json_path))
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["native"]["summary"]["libraries"] == 1


def test_malformed_elf_does_not_raise():
    report = audit_elf_bytes(b"not an elf", "lib/arm64-v8a/bad.so")
    assert report["ok"] is False
    assert report["errors"]
    assert report["findings"]


def test_security_audit_native_payload_uses_elf_parser(tmp_path):
    from src.security_audit import _native_audit

    apk = tmp_path / "base.apk"
    _make_apk(apk, _synthetic_elf())
    with zipfile.ZipFile(apk) as archive:
        native = _native_audit(archive)

    assert native["summary"]["libraries"] == 1
    assert native["libs"][0]["stack_protector"] is True
    assert native["libs"][0]["security"]["full_relro"] is True
    assert "JNI_OnLoad" in native["libs"][0]["jni_exports"]
    assert any(item["rule"] == "Native 危险函数导入" for item in native["findings"])


def test_automation_analyze_writes_native_artifact(tmp_path):
    from src.automation import AutomationSession

    apk = tmp_path / "base.apk"
    _make_apk(apk, _synthetic_elf())
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path / "analysis"))
    result = session.analyze_apk(apk_path=str(apk), output_dir=str(tmp_path / "work"), use_jadx=False)

    assert result["native"]["summary"]["libraries"] == 1
    assert result["native_json"] and Path(result["native_json"]).is_file()
    payload = json.loads(Path(result["native_json"]).read_text(encoding="utf-8"))
    assert payload["schema"] == "badger.native_audit.v1"


def test_auto_reverse_exposes_native_summary(tmp_path):
    from src.auto_ops import AutoOps
    from src.automation import AutomationSession

    apk = tmp_path / "base.apk"
    _make_apk(apk, _synthetic_elf())
    session = AutomationSession(adb_path=sys.executable, analysis_dir=str(tmp_path / "analysis"))
    result = AutoOps(session).reverse(
        apk_path=str(apk),
        output_dir=str(tmp_path / "work"),
        use_jadx=False,
        generate_hooks=False,
        include_apk_audit=False,
        include_source_audit=False,
    )

    assert result["native"]["summary"]["libraries"] == 1
    assert result["secret_scan"]["native_json"]
    assert any(item["rule"] == "Native 危险函数导入" for item in result["native"]["findings"])
