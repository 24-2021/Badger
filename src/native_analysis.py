"""Dependency-free ELF/Shared Object analysis for Android APKs.

The Java layer is covered by jadx/source scans.  This module adds the other
half of an Android app: native ``lib/<abi>/*.so`` libraries.  It parses ELF
headers, program/section metadata, dynamic symbols and hardening flags, then
extracts strings, JNI entry points and suspicious native indicators without
executing the library.

The parser is intentionally defensive: malformed or truncated shared objects
produce an error/partial result instead of raising, and every read is bounded.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import struct
import zipfile
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_LIB_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_LIBS = 128
MAX_STRINGS = 30000
MAX_FINDINGS = 500
MAX_SYMBOLS = 6000
MAX_SOURCE_FILES = 5000
MAX_SOURCE_BYTES = 2 * 1024 * 1024

ELF_MAGIC = b"\x7fELF"
ET_EXEC = 2
ET_DYN = 3
EM_386 = 3
EM_MIPS = 8
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PT_GNU_PROPERTY = 0x6474E553

SHT_SYMTAB = 2
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_DYNSYM = 11

SHN_UNDEF = 0
SHN_ABS = 0xFFF1
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_BIND_NOW = 0x8
DF_TEXTREL = 0x4
DF_1_NOW = 0x1

MACHINE_NAMES = {
    EM_386: "x86",
    EM_MIPS: "mips",
    EM_ARM: "arm",
    EM_X86_64: "x86_64",
    EM_AARCH64: "aarch64",
    EM_RISCV: "riscv",
}

_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{5,}")
_URL_RE = re.compile(r"(?i)(?:https?|wss?|ftp)://[^\s\"'<>]{4,}")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PATH_RE = re.compile(r"(?:(?:/data|/system|/proc|/sdcard|/vendor|/apex|/dev)/[^\s\"'<>]{2,})")
_JNI_DESC_RE = re.compile(r"L(?:[A-Za-z_$][\w$]*/)*[A-Za-z_$][\w$]*;")
_JAVA_NATIVE_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:public|protected|private|static|final|synchronized|native|abstract|strictfp)\s+)*"
    r"native\s+[^;\n(){}]{1,120}?\s+([A-Za-z_$][\w$]*)\s*\("
)
_KOTLIN_EXTERNAL_RE = re.compile(r"(?m)\bexternal\s+fun\s+([A-Za-z_$][\w$]*)\s*\(")
_PACKAGE_RE = re.compile(r"(?m)^\s*package\s+([A-Za-z_][\w.]*)\s*;")
_CLASS_RE = re.compile(r"\b(?:class|interface|object|enum)\s+([A-Za-z_$][\w$]*)")
_LOAD_LIBRARY_RE = re.compile(r'System\.loadLibrary\s*\(\s*["\']([^"\']+)["\']')

_ANTI_TOKENS = (
    "frida", "gum-js-loop", "substrate", "xposed", "magisk", "tracerpid",
    "ptrace", "gdbserver", "android_server", "ro.debuggable", "ro.secure",
    "/system/bin/su", "/proc/self/maps", "isDebuggerConnected", "jdwp",
)
_CRYPTO_TOKENS = (
    "openssl", "evp_", "aes_", "des_", "rc4", "md5", "sha1", "sha256",
    "hmac", "ssl_ctx", "x509_", "certificate", "pinning",
)
_DANGEROUS_IMPORTS = {
    "system", "popen", "execve", "execl", "execv", "fork", "ptrace",
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "sscanf",
    "memcpy", "memmove", "memset", "dlopen", "dlsym", "dlerror",
}
_CRYPTO_IMPORTS = {
    "ssl_ctx_new", "ssl_ctx_set_verify", "ssl_read", "ssl_write", "ssl_connect",
    "ssl_get_peer_certificate", "x509_verify_cert", "x509_get_pubkey",
    "evp_encryptinit", "evp_decryptinit", "evp_cipherinit",
    "aes_set_encrypt_key", "aes_set_decrypt_key", "md5", "sha1", "sha256",
}
_JNI_IMPORTS = {
    "registernatives", "getstringutfchars", "newstringutf", "findclass",
    "getmethodid", "callobjectmethod", "getenv", "getjavavm",
}


def _safe_text(value: Any) -> str:
    return str(value or "").replace("\x00", "").strip()


def _finding(
    rule: str,
    severity: str,
    match: str,
    file: str,
    context: str = "",
    description: str = "",
) -> Dict[str, Any]:
    return {
        "rule": _safe_text(rule),
        "severity": severity if severity in {"critical", "high", "medium", "low", "info"} else "info",
        "match": _safe_text(match)[:500],
        "file": _safe_text(file),
        "line": 0,
        "context": _safe_text(context)[:1200],
        "description": _safe_text(description)[:500],
    }


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = float(len(data))
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _cstr(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end < 0:
        end = len(data)
    return data[offset:end].decode("utf-8", errors="replace").strip()


def _u(data: bytes, endian: str, fmt: str, offset: int) -> Optional[Tuple[Any, ...]]:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        return None
    try:
        return struct.unpack_from(endian + fmt, data, offset)
    except struct.error:
        return None


class ELFInfo:
    """A small, bounds-checked ELF reader."""

    def __init__(self, data: bytes):
        self.data = data
        self.errors: List[str] = []
        self.bits = 0
        self.endian = "<"
        self.type = 0
        self.machine = 0
        self.entry = 0
        self.phoff = 0
        self.shoff = 0
        self.phentsize = 0
        self.phnum = 0
        self.shentsize = 0
        self.shnum = 0
        self.shstrndx = 0
        self.programs: List[Dict[str, Any]] = []
        self.sections: List[Dict[str, Any]] = []
        self.dynamic: List[Tuple[int, int]] = []
        self.dynstr = b""
        self.symbols: List[Dict[str, Any]] = []
        self.imports: List[str] = []
        self.exports: List[str] = []
        self.notes: Dict[str, Any] = {}
        self._parse_header()
        self._parse_programs()
        self._parse_sections()
        self._parse_dynamic()
        self._parse_symbols()
        self._parse_notes()

    @property
    def endian_name(self) -> str:
        return "little" if self.endian == "<" else "big"

    def _parse_header(self) -> None:
        data = self.data
        if len(data) < 16 or data[:4] != ELF_MAGIC:
            self.errors.append("不是 ELF 文件")
            return
        cls = data[4]
        endian = data[5]
        if cls not in (1, 2) or endian not in (1, 2):
            self.errors.append("ELF class/endian 无效")
            return
        self.bits = 64 if cls == 2 else 32
        self.endian = "<" if endian == 1 else ">"
        if self.bits == 64:
            fmt = "HHIQQQIHHHHHH"
        else:
            fmt = "HHIIIIIHHHHHH"
        values = _u(data, self.endian, fmt, 16)
        if values is None:
            self.errors.append("ELF header 被截断")
            return
        (
            self.type, self.machine, _version, self.entry, self.phoff, self.shoff,
            _flags, _ehsize, self.phentsize, self.phnum, self.shentsize, self.shnum,
            self.shstrndx,
        ) = values

    def _parse_programs(self) -> None:
        if not self.phnum or not self.phentsize:
            return
        if self.phnum > 512:
            self.errors.append("program header 数量异常")
            return
        fmt = "IIQQQQQQ" if self.bits == 64 else "IIIIIIII"
        need = struct.calcsize(fmt)
        if self.phentsize < need:
            self.errors.append("program header 大小无效")
            return
        for index in range(self.phnum):
            values = _u(self.data, self.endian, fmt, self.phoff + index * self.phentsize)
            if values is None:
                self.errors.append("program header 被截断")
                break
            if self.bits == 64:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = values
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = values
            self.programs.append(
                {
                    "type": p_type,
                    "flags": p_flags,
                    "offset": p_offset,
                    "vaddr": p_vaddr,
                    "filesz": p_filesz,
                    "memsz": p_memsz,
                    "align": p_align,
                }
            )

    def _parse_sections(self) -> None:
        if not self.shnum or not self.shentsize:
            return
        if self.shnum > 1024:
            self.errors.append("section header 数量异常")
            return
        fmt = "IIQQQQIIQQ" if self.bits == 64 else "IIIIIIIIII"
        need = struct.calcsize(fmt)
        if self.shentsize < need:
            self.errors.append("section header 大小无效")
            return
        raw = []
        for index in range(self.shnum):
            values = _u(self.data, self.endian, fmt, self.shoff + index * self.shentsize)
            if values is None:
                self.errors.append("section header 被截断")
                break
            name, sh_type, flags, addr, offset, size, link, info, align, entsize = values
            raw.append(
                {
                    "name_off": name,
                    "type": sh_type,
                    "flags": flags,
                    "addr": addr,
                    "offset": offset,
                    "size": size,
                    "link": link,
                    "info": info,
                    "align": align,
                    "entsize": entsize,
                }
            )
        shstr = b""
        if 0 <= self.shstrndx < len(raw):
            item = raw[self.shstrndx]
            if item["type"] != SHT_NOBITS:
                shstr = self._slice(item["offset"], item["size"])
        for item in raw:
            item["name"] = _cstr(shstr, int(item.get("name_off", 0)))
        self.sections = raw

    def _slice(self, offset: int, size: int) -> bytes:
        if offset < 0 or size <= 0 or offset >= len(self.data):
            return b""
        return self.data[offset: min(len(self.data), offset + size)]

    def section(self, name: str) -> Optional[Dict[str, Any]]:
        return next((item for item in self.sections if item.get("name") == name), None)

    def section_data(self, item: Dict[str, Any]) -> bytes:
        if item.get("type") == SHT_NOBITS:
            return b""
        return self._slice(int(item.get("offset", 0)), int(item.get("size", 0)))

    def _vaddr_to_offset(self, address: int) -> int:
        for item in self.programs:
            if item["type"] != PT_LOAD:
                continue
            start = item["vaddr"]
            if start <= address < start + item["filesz"]:
                return int(item["offset"] + address - start)
        return -1

    def _parse_dynamic(self) -> None:
        raw = b""
        for item in self.programs:
            if item["type"] == PT_DYNAMIC:
                raw = self._slice(item["offset"], item["filesz"])
                break
        if not raw:
            item = self.section(".dynamic")
            if item is not None:
                raw = self.section_data(item)
        if not raw:
            return
        fmt = "qQ" if self.bits == 64 else "iI"
        size = struct.calcsize(fmt)
        for offset in range(0, len(raw) - size + 1, size):
            try:
                tag, value = struct.unpack_from(self.endian + fmt, raw, offset)
            except struct.error:
                break
            if tag == DT_NULL:
                break
            self.dynamic.append((int(tag), int(value)))

        dynstr = b""
        dynsec = self.section(".dynamic")
        if dynsec is not None:
            link = int(dynsec.get("link", 0))
            if 0 <= link < len(self.sections):
                dynstr = self.section_data(self.sections[link])
        if not dynstr:
            candidate = self.section(".dynstr")
            if candidate is not None:
                dynstr = self.section_data(candidate)
        if not dynstr:
            strtab = self._dynamic_value(DT_STRTAB)
            strsz = self._dynamic_value(DT_STRSZ)
            if strtab is not None:
                offset = self._vaddr_to_offset(strtab)
                if offset >= 0:
                    size = int(strsz) if strsz else max(0, len(self.data) - offset)
                    dynstr = self._slice(offset, size)
        self.dynstr = dynstr

    def _dynamic_value(self, tag: int) -> Optional[int]:
        return next((value for item_tag, value in self.dynamic if item_tag == tag), None)

    def _parse_symbols(self) -> None:
        seen = set()
        for section in self.sections:
            if section.get("type") not in (SHT_DYNSYM, SHT_SYMTAB):
                continue
            raw = self.section_data(section)
            fmt = "IBBHQQ" if self.bits == 64 else "IIIBBH"
            need = struct.calcsize(fmt)
            entsize = int(section.get("entsize") or need)
            if entsize < need or not raw:
                continue
            link = int(section.get("link", 0))
            strtab = b""
            if 0 <= link < len(self.sections):
                strtab = self.section_data(self.sections[link])
            if not strtab and section.get("name") == ".dynsym":
                strtab = self.dynstr
            if not strtab:
                continue
            for offset in range(0, len(raw) - need + 1, entsize):
                if len(self.symbols) >= MAX_SYMBOLS:
                    break
                try:
                    if self.bits == 64:
                        name_off, info, _other, shndx, value, size = struct.unpack_from(
                            self.endian + fmt, raw, offset
                        )
                    else:
                        name_off, value, size, info, _other, shndx = struct.unpack_from(
                            self.endian + fmt, raw, offset
                        )
                except struct.error:
                    break
                name = _cstr(strtab, int(name_off))
                if not name:
                    continue
                binding = (info >> 4) & 0xF
                sym_type = info & 0xF
                key = (name, shndx, value, binding)
                if key in seen:
                    continue
                seen.add(key)
                item = {
                    "name": name,
                    "value": value,
                    "size": size,
                    "binding": binding,
                    "type": sym_type,
                    "shndx": shndx,
                    "section": section.get("name", ""),
                }
                self.symbols.append(item)
                if shndx == SHN_UNDEF:
                    if name not in self.imports:
                        self.imports.append(name)
                elif binding in (1, 2) and name not in self.exports:
                    self.exports.append(name)

    def _parse_notes(self) -> None:
        notes: List[bytes] = []
        for section in self.sections:
            name = section.get("name", "")
            if section.get("type") != SHT_NOTE and "gnu.property" not in name:
                continue
            raw = self.section_data(section)
            if raw:
                notes.append(raw)
        for item in self.programs:
            if item["type"] == PT_GNU_PROPERTY:
                raw = self._slice(item["offset"], item["filesz"])
                if raw:
                    notes.append(raw)
        seen = set()
        for raw in notes:
            if raw in seen:
                continue
            seen.add(raw)
            offset = 0
            while offset + 12 <= len(raw):
                header = _u(raw, self.endian, "III", offset)
                if header is None:
                    break
                namesz, descsz, note_type = header
                offset += 12
                name_end = offset + namesz
                desc_start = name_end + ((4 - namesz % 4) % 4)
                desc_end = desc_start + descsz
                if desc_start > len(raw) or desc_end > len(raw):
                    break
                note_name = raw[offset:name_end].rstrip(b"\x00").decode("ascii", "replace")
                desc = raw[desc_start:desc_end]
                if note_type == 5 or note_name == "GNU":
                    self._parse_gnu_properties(desc)
                elif note_name == "Android":
                    text = desc.decode("utf-8", errors="replace").strip("\x00 ")
                    if text:
                        self.notes["android_ident"] = text[:200]
                offset = desc_end + ((4 - descsz % 4) % 4)

    def _parse_gnu_properties(self, desc: bytes) -> None:
        offset = 0
        while offset + 8 <= len(desc):
            header = _u(desc, self.endian, "II", offset)
            if header is None:
                break
            prop_type, size = header
            offset += 8
            value = desc[offset: offset + size]
            offset += size + ((8 - size % 8) % 8)
            if prop_type == 0xC0000000 and len(value) >= 4:  # AARCH64_FEATURE_1_AND
                bits = struct.unpack_from(self.endian + "I", value, 0)[0]
                self.notes["bti"] = bool(bits & 1)
                self.notes["pac"] = bool(bits & 2)

    def security(self) -> Dict[str, Any]:
        stack = next((item for item in self.programs if item["type"] == PT_GNU_STACK), None)
        nx = None if stack is None else not bool(stack["flags"] & 1)
        relro = any(item["type"] == PT_GNU_RELRO for item in self.programs)
        flags = self._dynamic_value(DT_FLAGS) or 0
        flags_1 = self._dynamic_value(DT_FLAGS_1) or 0
        bind_now = bool(
            self._dynamic_value(DT_BIND_NOW) is not None
            or flags & DF_BIND_NOW
            or flags_1 & DF_1_NOW
        )
        textrel = bool(self._dynamic_value(DT_TEXTREL) is not None or flags & DF_TEXTREL)
        rwx = any(
            item["type"] == PT_LOAD and bool(item["flags"] & 0x2) and bool(item["flags"] & 0x1)
            for item in self.programs
        )
        canary = b"__stack_chk_fail" in self.data or b"__stack_chk_guard" in self.data
        fortify = any(name.endswith("_chk") and name.startswith("__") for name in self.imports)
        stripped = not any(item.get("type") == SHT_SYMTAB for item in self.sections)
        return {
            "nx": nx,
            "relro": relro,
            "bind_now": bind_now,
            "full_relro": bool(relro and bind_now),
            "textrel": textrel,
            "rwx_segments": rwx,
            "stack_canary": canary,
            "fortify": fortify,
            "stripped": stripped,
            "bti": self.notes.get("bti"),
            "pac": self.notes.get("pac"),
        }

    def dynamic_info(self) -> Dict[str, Any]:
        needed = []
        soname = ""
        rpath = []
        runpath = []
        for tag, value in self.dynamic:
            text = _cstr(self.dynstr, value)
            if tag == DT_NEEDED and text:
                needed.append(text)
            elif tag == DT_SONAME:
                soname = text
            elif tag == DT_RPATH:
                rpath = [item for item in text.split(":") if item]
            elif tag == DT_RUNPATH:
                runpath = [item for item in text.split(":") if item]
        interp = ""
        for item in self.programs:
            if item["type"] == PT_INTERP:
                interp = _cstr(self._slice(item["offset"], item["filesz"]), 0)
                break
        return {
            "needed": needed[:100],
            "soname": soname,
            "rpath": rpath,
            "runpath": runpath,
            "interp": interp,
        }

    def section_summary(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for item in self.sections:
            if item.get("type") in (SHT_NOBITS, 0):
                continue
            name = item.get("name", "")
            if not name:
                continue
            size = int(item.get("size", 0))
            entry: Dict[str, Any] = {
                "size": size,
                "type": item.get("type"),
                "flags": item.get("flags"),
            }
            if name in (".text", ".rodata", ".data") and size >= 4096:
                entry["entropy"] = round(_entropy(self.section_data(item)), 3)
            result[name] = entry
        return result


def _machine_name(machine: int) -> str:
    return MACHINE_NAMES.get(machine, f"EM_{machine}")


def _abi_from_path(path: str) -> str:
    match = re.search(r"(?:^|/)lib/([^/]+)/", path.replace("\\", "/"))
    return match.group(1) if match else ""


def _extract_strings(data: bytes, limit: int = MAX_STRINGS) -> List[str]:
    strings: List[str] = []
    seen = set()
    for match in _PRINTABLE_RE.finditer(data):
        value = match.group(0).decode("ascii", errors="replace").strip()
        if len(value) < 5 or value in seen:
            continue
        seen.add(value)
        strings.append(value)
        if len(strings) >= max(1000, min(int(limit or MAX_STRINGS), 100000)):
            break
    return strings


def _has_token(value: str, tokens: Sequence[str]) -> bool:
    for token in tokens:
        token = token.lower()
        if not token:
            continue
        if "/" in token:
            if token in value:
                return True
            continue
        if re.search(r"(?<![a-z0-9])" + re.escape(token) + r"(?![a-z0-9])", value):
            return True
    return False


def _categories(strings: Sequence[str]) -> Dict[str, List[str]]:
    urls: List[str] = []
    ips: List[str] = []
    paths: List[str] = []
    jni_descriptors: List[str] = []
    anti: List[str] = []
    crypto: List[str] = []
    libs: List[str] = []
    for value in strings:
        url_match = _URL_RE.search(value)
        if url_match and len(urls) < 80:
            urls.append(url_match.group(0)[:500])
        ip_match = _IP_RE.search(value)
        if ip_match and len(ips) < 40:
            ips.append(ip_match.group(0)[:200])
        path_match = _PATH_RE.search(value)
        if path_match and len(paths) < 80:
            paths.append(path_match.group(0)[:300])
        descriptor_match = _JNI_DESC_RE.search(value)
        if descriptor_match and len(jni_descriptors) < 80:
            jni_descriptors.append(descriptor_match.group(0)[:200])
        lowered = value.lower()
        if _has_token(lowered, _ANTI_TOKENS) and len(anti) < 60:
            anti.append(value[:300])
        if _has_token(lowered, _CRYPTO_TOKENS) and len(crypto) < 60:
            crypto.append(value[:300])
        if value.endswith(".so") and len(libs) < 60:
            libs.append(value[:200])
    return {
        "urls": list(dict.fromkeys(urls)),
        "ips": list(dict.fromkeys(ips)),
        "paths": list(dict.fromkeys(paths)),
        "jni_descriptors": list(dict.fromkeys(jni_descriptors)),
        "anti_debug": list(dict.fromkeys(anti)),
        "crypto": list(dict.fromkeys(crypto)),
        "libraries": list(dict.fromkeys(libs)),
    }


def _rule_findings(
    strings: Sequence[str],
    file: str,
    rules: Optional[Sequence[Tuple[Any, Any]]],
) -> List[Dict[str, Any]]:
    if not rules:
        return []
    findings: List[Dict[str, Any]] = []
    seen = set()
    for value in strings:
        for rule, pattern in rules:
            name = _safe_text(getattr(rule, "name", ""))
            if not name:
                continue
            try:
                match = pattern.search(value)
            except Exception:
                continue
            if not match:
                continue
            matched = match.group(1) if match.groups() else match.group(0)
            matched = _safe_text(matched)
            if not matched:
                continue
            key = (name, matched)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                _finding(
                    name,
                    _safe_text(getattr(rule, "severity", "info")) or "info",
                    matched[:500],
                    file,
                    context=value[:500],
                    description=_safe_text(getattr(rule, "description", "")),
                )
            )
            if len(findings) >= MAX_FINDINGS:
                return findings
    return findings


def audit_elf_bytes(
    data: bytes,
    path: str,
    *,
    apk: str = "",
    abi: str = "",
    rules: Optional[Sequence[Tuple[Any, Any]]] = None,
    max_strings: int = MAX_STRINGS,
) -> Dict[str, Any]:
    """Parse one ELF shared object and return a JSON-safe report."""
    display = f"{os.path.basename(apk)}!{path}" if apk else path
    size = len(data)
    digest = hashlib.sha256(data).hexdigest()
    info = ELFInfo(data)
    security = info.security() if not info.errors or info.bits else {}
    dynamic = info.dynamic_info() if info.bits else {}
    strings = _extract_strings(data, max_strings)
    categories = _categories(strings)
    findings: List[Dict[str, Any]] = []
    if info.errors:
        findings.append(_finding("Native ELF 解析失败", "info", "; ".join(info.errors[:3]), display))
    if security.get("nx") is False:
        findings.append(_finding("Native 可执行栈", "high", "PT_GNU_STACK 带 X 权限", display, "栈可执行，便于 shellcode 利用"))
    if security.get("rwx_segments"):
        findings.append(_finding("Native RWX 段", "high", "PT_LOAD 同时可写可执行", display, "存在 W+X 映射"))
    if security.get("textrel"):
        findings.append(_finding("Native 文本重定位", "medium", "DT_TEXTREL/DF_TEXTREL", display, "代码段需要运行时重定位"))
    if security.get("relro") is False:
        findings.append(_finding("Native 缺少 RELRO", "low", "未发现 PT_GNU_RELRO", display, "GOT 可被部分覆盖"))
    elif security.get("full_relro") is False:
        findings.append(_finding("Native 非 Full RELRO", "info", "RELRO=true, BIND_NOW=false", display, "GOT 延迟绑定"))
    if security.get("stack_canary") is False:
        findings.append(_finding("Native 缺少栈保护", "medium", "未发现 __stack_chk_fail/__stack_chk_guard", display, "栈溢出缓解不足"))
    if security.get("fortify") is False:
        findings.append(_finding("Native 未启用 FORTIFY", "info", "未发现 __*_chk 导入", display, "常见危险函数缺少编译期检查"))
    if security.get("stripped"):
        findings.append(_finding("Native 符号已剥离", "info", "没有 .symtab", display, "动态符号仍可能保留"))
    if dynamic.get("rpath") or dynamic.get("runpath"):
        value = ":".join(dynamic.get("rpath") or dynamic.get("runpath") or [])
        findings.append(_finding("Native 存在 RPATH/RUNPATH", "low", value, display, "加载器搜索路径可被劫持"))
    imports_lower = {name.lower() for name in info.imports}
    dangerous = sorted(imports_lower & _DANGEROUS_IMPORTS)
    if dangerous:
        severity = "medium" if {"system", "popen", "execve", "execl", "fork"} & set(dangerous) else "low"
        findings.append(_finding("Native 危险函数导入", severity, ", ".join(dangerous[:30]), display, "命令执行/不安全字符串函数需结合调用点确认"))
    crypto = sorted(imports_lower & _CRYPTO_IMPORTS)
    jni = [name for name in info.exports if name.startswith("Java_") or name in ("JNI_OnLoad", "JNI_OnUnload")]
    if jni:
        findings.append(_finding("Native JNI 入口", "info", ", ".join(jni[:30]), display, "可从 Java 层直接调用的 native 入口"))
    if categories["anti_debug"]:
        findings.append(_finding("Native 反调试/反注入特征", "info", "; ".join(categories["anti_debug"][:10]), display, "可能是防护逻辑，也可能是调试检测"))
    if categories["urls"]:
        findings.append(_finding("Native 硬编码 URL", "low", categories["urls"][0], display, f"共 {len(categories['urls'])} 个 URL"))
    findings.extend(_rule_findings(strings, display, rules))
    if len(findings) > MAX_FINDINGS:
        findings = findings[:MAX_FINDINGS]
    return {
        "ok": not info.errors,
        "path": path,
        "apk": apk,
        "abi": abi or _abi_from_path(path),
        "sha256": digest,
        "size": size,
        "arch": _machine_name(info.machine),
        "bits": info.bits,
        "endian": info.endian_name,
        "elf_type": {ET_EXEC: "executable", ET_DYN: "shared-object"}.get(info.type, str(info.type)),
        "security": security,
        "dynamic": dynamic,
        "sections": info.section_summary(),
        "symbols": {
            "imports": info.imports[:800],
            "exports": info.exports[:800],
            "import_count": len(info.imports),
            "export_count": len(info.exports),
            "jni_exports": jni[:200],
            "jni_imports": sorted(name for name in info.imports if name.lower() in _JNI_IMPORTS),
            "crypto_imports": crypto[:80],
        },
        "strings": {
            **categories,
            "count": len(strings),
        },
        "notes": info.notes,
        "findings": findings,
        "errors": info.errors,
    }


def _jni_mangle(value: str) -> str:
    out: List[str] = []
    for char in value:
        if char.isascii() and char.isalnum():
            out.append(char)
        elif char == "_":
            out.append("_1")
        elif char == ".":
            out.append("_")
        elif char == "$":
            out.append("_00024")
        elif char == ";":
            out.append("_2")
        elif char == "[":
            out.append("_3")
        elif char == "/":
            out.append("_")
        else:
            out.append("_0%04x" % ord(char))
    return "".join(out)


def scan_java_native_methods(root: str, package: str = "") -> Dict[str, Any]:
    """Find Java/Kotlin native declarations and System.loadLibrary calls.

    The source tree is optional; without it the native report still covers
    symbols, imports and JNI exports from the ELF files.
    """
    methods: List[Dict[str, Any]] = []
    libraries: List[str] = []
    if not root or not os.path.isdir(root):
        return {"methods": [], "libraries": [], "files": 0, "errors": ["没有可扫描的 Java/Kotlin 源码目录"]}
    errors: List[str] = []
    scanned = 0
    for base, dirs, names in os.walk(root):
        dirs[:] = [name for name in dirs if name not in {".git", "build", ".gradle", "node_modules"}]
        for name in names:
            if not name.endswith((".java", ".kt")):
                continue
            if scanned >= MAX_SOURCE_FILES:
                break
            path = os.path.join(base, name)
            try:
                if os.path.getsize(path) > MAX_SOURCE_BYTES:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError as exc:
                errors.append(f"{path}: {exc}")
                continue
            scanned += 1
            package_match = _PACKAGE_RE.search(text)
            file_package = package_match.group(1) if package_match else package
            classes = _CLASS_RE.findall(text)
            class_name = classes[0] if classes else os.path.splitext(name)[0]
            for match in list(_JAVA_NATIVE_RE.finditer(text)) + list(_KOTLIN_EXTERNAL_RE.finditer(text)):
                method = match.group(1)
                guess = "Java_" + _jni_mangle(file_package) + "_" + _jni_mangle(class_name) + "_" + _jni_mangle(method)
                methods.append(
                    {
                        "file": os.path.relpath(path, root),
                        "package": file_package,
                        "class": class_name,
                        "method": method,
                        "jni_guess": guess,
                        "line": text.count("\n", 0, match.start()) + 1,
                    }
                )
                if len(methods) >= 500:
                    break
            for match in _LOAD_LIBRARY_RE.finditer(text):
                libraries.append(match.group(1))
            if len(methods) >= 500:
                break
        if len(methods) >= 500:
            break
    return {
        "methods": methods,
        "libraries": sorted(set(libraries)),
        "files": scanned,
        "errors": errors[:50],
    }


def _match_java_methods(libs: Sequence[Dict[str, Any]], java_info: Dict[str, Any]) -> Dict[str, Any]:
    exports = set()
    for lib in libs:
        exports.update(lib.get("symbols", {}).get("exports") or [])
    resolved = []
    unresolved = []
    for item in java_info.get("methods") or []:
        guess = item.get("jni_guess", "")
        found = [name for name in exports if name == guess or name.startswith(guess + "__")]
        if found:
            resolved.append({**item, "exports": sorted(found)[:10]})
        else:
            unresolved.append(item)
    return {
        "methods": list(java_info.get("methods") or []),
        "resolved": resolved[:200],
        "unresolved": unresolved[:200],
        "resolved_count": len(resolved),
        "unresolved_count": len(unresolved),
        "libraries": list(java_info.get("libraries") or []),
        "files": java_info.get("files", 0),
        "errors": java_info.get("errors") or [],
    }


def _summarize(
    libs: Sequence[Dict[str, Any]],
    java_info: Dict[str, Any],
    errors: Sequence[str],
    findings: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    counts: Counter = Counter()
    abis = sorted({item.get("abi") for item in libs if item.get("abi")})
    source_findings = findings
    if source_findings is None:
        source_findings = [finding for lib in libs for finding in (lib.get("findings") or [])]
    for finding in source_findings:
        counts[finding.get("severity", "info")] += 1
    jni = sum(len(item.get("symbols", {}).get("jni_exports") or []) for item in libs)
    return {
        "libraries": len(libs),
        "abis": abis,
        "jni_exports": jni,
        "java_native_methods": len(java_info.get("methods") or []),
        "resolved_java_methods": sum(
            1 for item in java_info.get("resolved") or []
        ),
        "unresolved_java_methods": len(java_info.get("unresolved") or []),
        "findings": dict(counts),
        "errors": len(errors),
    }


def audit_apk_native(
    apk_files: Sequence[str],
    *,
    sources_dir: str = "",
    package: str = "",
    rules: Optional[Sequence[Tuple[Any, Any]]] = None,
    max_libs: int = MAX_LIBS,
    max_strings: int = MAX_STRINGS,
) -> Dict[str, Any]:
    """Analyze every ``lib/<abi>/*.so`` entry in one or more APKs."""
    string_limit = max(1000, min(int(max_strings or MAX_STRINGS), 100000))
    files = [os.path.abspath(path) for path in apk_files if path and os.path.isfile(path)]
    errors: List[str] = []
    warnings: List[str] = []
    libs: List[Dict[str, Any]] = []
    total_bytes = 0
    limit = max(1, min(int(max_libs or MAX_LIBS), MAX_LIBS))
    for apk_path in files:
        try:
            archive = zipfile.ZipFile(apk_path)
        except (OSError, zipfile.BadZipFile) as exc:
            errors.append(f"{os.path.basename(apk_path)}: {exc}")
            continue
        with archive:
            for info in archive.infolist():
                if len(libs) >= limit:
                    warnings.append(f"达到 .so 数量上限 {limit}，其余已跳过")
                    break
                name = info.filename
                lowered = name.lower()
                if info.is_dir() or not lowered.startswith("lib/") or not lowered.endswith(".so"):
                    continue
                if info.file_size > MAX_LIB_BYTES:
                    warnings.append(f"{os.path.basename(apk_path)}!{name}: 超过 {MAX_LIB_BYTES // 1024 // 1024} MB，已跳过")
                    continue
                if total_bytes + info.file_size > MAX_TOTAL_BYTES:
                    warnings.append(f"{os.path.basename(apk_path)}!{name}: 累计大小超限，已停止")
                    break
                try:
                    data = archive.read(info)
                except (KeyError, OSError, RuntimeError, EOFError, NotImplementedError, zipfile.BadZipFile) as exc:
                    errors.append(f"{os.path.basename(apk_path)}!{name}: {exc}")
                    continue
                total_bytes += len(data)
                lib = audit_elf_bytes(
                    data,
                    name,
                    apk=apk_path,
                    abi=_abi_from_path(name),
                    rules=rules,
                    max_strings=string_limit,
                )
                libs.append(lib)
                errors.extend(f"{os.path.basename(apk_path)}!{name}: {item}" for item in lib.get("errors") or [])
    java_info = scan_java_native_methods(sources_dir, package) if sources_dir else {
        "methods": [], "libraries": [], "files": 0, "errors": []
    }
    java_summary = _match_java_methods(libs, java_info)
    findings: List[Dict[str, Any]] = []
    for lib in libs:
        findings.extend(lib.get("findings") or [])
    for item in java_summary.get("unresolved") or []:
        findings.append(
            _finding(
                "Java native 方法未匹配 SO 导出",
                "info",
                f"{item.get('class')}.{item.get('method')}",
                item.get("file", ""),
                f"预期 {item.get('jni_guess', '')}；可能动态注册、混淆或位于其他 split APK",
            )
        )
    findings = findings[:MAX_FINDINGS]
    summary = _summarize(libs, java_summary, errors, findings)
    return {
        "schema": "badger.native_audit.v1",
        "ok": not errors,
        "package": package,
        "apk_files": files,
        "sources_dir": os.path.abspath(sources_dir) if sources_dir else "",
        "libs": libs,
        "java": java_summary,
        "findings": findings,
        "summary": summary,
        "errors": list(dict.fromkeys(errors))[:200],
        "warnings": list(dict.fromkeys(warnings))[:200],
        "limitations": [
            "仅做静态 ELF/字符串/符号分析，不执行 .so，不做反编译或控制流还原。",
            "动态注册的 JNI、运行时解密字符串、VMP/加固壳和自定义链接器可能无法覆盖。",
            "Native 安全项是线索，不等同于可利用漏洞；需结合调用点和设备验证。",
        ],
    }


def audit_native_paths(
    paths: Sequence[str],
    *,
    sources_dir: str = "",
    package: str = "",
    rules: Optional[Sequence[Tuple[Any, Any]]] = None,
    max_libs: int = MAX_LIBS,
) -> Dict[str, Any]:
    """Analyze APKs, directories or individual ``.so`` files."""
    limit = max(1, min(int(max_libs or MAX_LIBS), MAX_LIBS))
    apk_files = [path for path in paths if path.lower().endswith((".apk", ".apks", ".zip"))]
    so_files: List[str] = []
    for path in paths:
        if os.path.isdir(path):
            for base, _dirs, names in os.walk(path):
                so_files.extend(os.path.join(base, name) for name in names if name.lower().endswith(".so"))
        elif path.lower().endswith(".so"):
            so_files.append(path)
    report = audit_apk_native(
        apk_files,
        sources_dir=sources_dir,
        package=package,
        rules=rules,
        max_libs=limit,
    )
    for path in so_files[: max(0, limit - len(report["libs"]))]:
        try:
            if os.path.getsize(path) > MAX_LIB_BYTES:
                report.setdefault("warnings", []).append(f"{path}: 超过大小上限，已跳过")
                continue
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            report["errors"].append(f"{path}: {exc}")
            continue
        lib = audit_elf_bytes(data, path, rules=rules)
        report["libs"].append(lib)
        report["findings"].extend(lib.get("findings") or [])
    report["findings"] = report["findings"][:MAX_FINDINGS]
    if report["libs"]:
        report["summary"] = _summarize(
            report["libs"], report.get("java") or {}, report.get("errors") or [], report.get("findings") or []
        )
    report["apk_files"] = report.get("apk_files") or []
    report["ok"] = not report.get("errors")
    return report


def save_native_artifacts(analysis_dir: str, package: str, report: Dict[str, Any]) -> Dict[str, str]:
    """Write the native report next to the other analysis artifacts."""
    from .api_recon import _safe_name

    target = os.path.join(analysis_dir, _safe_name(package, "app"), "native")
    os.makedirs(target, exist_ok=True)
    path = os.path.join(target, "native_audit.json")
    import json

    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    return {"dir": os.path.abspath(target), "native_json": os.path.abspath(path)}


__all__ = [
    "ELFInfo",
    "audit_apk_native",
    "audit_elf_bytes",
    "audit_native_paths",
    "save_native_artifacts",
    "scan_java_native_methods",
]
