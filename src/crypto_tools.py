"""Request/response crypto analysis and transforms for Badger.

The MITM proxy already stores decrypted HTTP bodies.  This module adds the
next layer: encoding discovery, JWT inspection, ciphertext heuristics and
actual symmetric/asymmetric transforms.  Analysis is standard-library only;
PyCryptodome is loaded lazily so the APK scanner and proxy keep working when
the optional crypto backend is missing.
"""
from __future__ import annotations

import base64
import gzip
import json
import math
import os
import re
import zlib
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote_to_bytes

MAX_INPUT = 2 * 1024 * 1024
MAX_DECOMPRESSED = 16 * 1024 * 1024  # zip-bomb guard for gzip/zlib layers
MAX_PREVIEW = 4096
MAX_CANDIDATES = 60

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_URL_RE = re.compile(r"%[0-9a-fA-F]{2}")
_HASH_LENGTHS = {32: "MD5", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}


class CryptoError(ValueError):
    """A user-facing crypto/argument error."""


def shannon_entropy(value: Any) -> float:
    """Entropy in bits per symbol (bytes for binary input)."""
    if isinstance(value, bytes):
        data = value
    else:
        data = str(value).encode("utf-8", "replace")
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def printable_ratio(value: bytes) -> float:
    if not value:
        return 0.0
    text = value.decode("utf-8", "replace")
    good = sum(
        1
        for char in text
        if char != "\ufffd" and (char.isprintable() or char in "\n\r\t")
    )
    return good / max(1, len(text))


def _is_printable(value: bytes) -> bool:
    return printable_ratio(value) >= 0.85


def _coerce_text(data: Any) -> Tuple[str, bool]:
    if isinstance(data, bytes):
        raw = data
        try:
            text = raw.decode("utf-8")
            binary = False
        except UnicodeDecodeError:
            text = raw.decode("latin-1")
            binary = printable_ratio(raw) < 0.7
    else:
        text = str(data or "")
        binary = "\x00" in text
    if len(text) > MAX_INPUT:
        text = text[:MAX_INPUT]
    return text, binary


def _clip(value: str, limit: int = 160) -> str:
    value = str(value)
    if len(value) <= limit:
        return value
    return value[:limit] + f"...(共 {len(value)} 字符)"


def _preview_bytes(value: bytes, limit: int = 96) -> str:
    if not value:
        return "<empty>"
    if _is_printable(value):
        text = value.decode("utf-8", "replace")
        clipped = _clip(text, min(limit, MAX_PREVIEW))
        if len(value) > limit * 4:
            clipped += f" ... ({len(value)} bytes)"
        return clipped
    clipped = value[:limit].hex(" ")
    if len(value) > limit:
        clipped += f" ... ({len(value)} bytes)"
    return clipped


def _b64decode(value: str) -> Optional[bytes]:
    if not value:
        return None
    compact = re.sub(r"\s+", "", str(value))
    if compact.lower().startswith("base64:"):
        compact = compact[7:]
    if compact.startswith("data:") and ";base64," in compact:
        compact = compact.split(";base64,", 1)[1]
    if len(compact) < 4 or len(compact) % 4 == 1:
        return None
    padded = compact + "=" * ((4 - len(compact) % 4) % 4)
    for altchars in (None, b"-_"):
        try:
            raw = base64.b64decode(padded, altchars=altchars, validate=True)
            if raw:
                return raw
        except (ValueError, TypeError):
            continue
    return None


def _hex_bytes(value: str) -> Optional[bytes]:
    text = str(value or "").strip()
    if text.lower().startswith("hex:"):
        text = text[4:]
    if text.lower().startswith("0x"):
        text = text[2:]
    compact = re.sub(r"[\s:,_-]", "", text)
    if len(compact) < 2 or len(compact) % 2 or not _HEX_RE.match(compact):
        return None
    try:
        return bytes.fromhex(compact)
    except ValueError:
        return None


def _looks_hex(value: str) -> bool:
    text = str(value or "").strip()
    compact = re.sub(r"[\s:,_-]", "", text)
    if len(compact) < 8 or len(compact) % 2 or not _HEX_RE.match(compact):
        return False
    # A plain decimal timestamp is technically hex, but not a useful payload.
    return (
        text.lower().startswith("0x")
        or any(char in "abcdefABCDEF" for char in compact)
        or len(compact) >= 16
        or any(char in " \t:,_-" for char in text)
    )


def _looks_base64(value: str) -> bool:
    text = re.sub(r"\s+", "", str(value or ""))
    if text.startswith("data:") and ";base64," in text:
        return True
    if len(text) < 8 or len(text) % 4 == 1:
        return False
    if _looks_hex(text):
        return False
    if not (_B64_RE.match(text) or _B64URL_RE.match(text)):
        return False
    return _b64decode(text) is not None


def _b64url_decode(value: str) -> Optional[bytes]:
    text = str(value or "").strip()
    if not text:
        return None
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        return None


def _jwt_parts(token: str) -> Optional[Dict[str, Any]]:
    parts = str(token or "").strip().split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return None
    header_raw = _b64url_decode(parts[0])
    payload_raw = _b64url_decode(parts[1])
    if not header_raw or not payload_raw:
        return None
    try:
        header = json.loads(header_raw.decode("utf-8"))
        payload = json.loads(payload_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return {
        "header": header,
        "payload": payload,
        "alg": str(header.get("alg", "")),
        "typ": str(header.get("typ", "")),
        "kid": str(header.get("kid", "")),
        "signature_bytes": len(parts[2]) if parts[2] else 0,
    }


def detect_encodings(text: str) -> List[Dict[str, Any]]:
    """Return ordered encoding/format detections with a short preview."""
    value = str(text or "").strip()
    if not value:
        return []
    found: List[Dict[str, Any]] = []
    try:
        parsed = json.loads(value)
        if isinstance(parsed, (dict, list)):
            found.append(
                {
                    "kind": "json",
                    "confidence": "high",
                    "detail": f"JSON {type(parsed).__name__}，{len(parsed)} 个顶层元素",
                    "decoded_length": len(value),
                }
            )
    except ValueError:
        pass

    jwt = _jwt_parts(value)
    if jwt:
        found.append(
            {
                "kind": "jwt",
                "confidence": "high",
                "detail": f"JWT alg={jwt['alg'] or '?'}，payload 键 {list(jwt['payload'])[:8]}",
                "decoded_length": len(value),
            }
        )

    if _URL_RE.search(value):
        decoded = unquote_to_bytes(value)
        found.append(
            {
                "kind": "url",
                "confidence": "high",
                "detail": f"URL 编码，解码后 {len(decoded)} 字节",
                "decoded_length": len(decoded),
                "preview": _clip(decoded.decode("utf-8", "replace"), 120),
            }
        )

    hex_value = _hex_bytes(value) if _looks_hex(value) else None
    if hex_value is not None:
        found.append(
            {
                "kind": "hex",
                "confidence": "high" if any(c in "abcdefABCDEF" for c in value) else "medium",
                "detail": f"十六进制，{len(hex_value)} 字节；熵 {shannon_entropy(hex_value):.2f}",
                "decoded_length": len(hex_value),
                "preview": _preview_bytes(hex_value, 48),
            }
        )

    if _looks_base64(value) and hex_value is None:
        raw = _b64decode(value)
        if raw:
            found.append(
                {
                    "kind": "base64",
                    "confidence": "high" if ("=" in value or len(value) >= 24) else "medium",
                    "detail": (
                        f"Base64，解码后 {len(raw)} 字节；"
                        f"熵 {shannon_entropy(raw):.2f}；可打印 {printable_ratio(raw):.0%}"
                    ),
                    "decoded_length": len(raw),
                    "preview": _preview_bytes(raw, 64),
                }
            )

    if printable_ratio(value.encode("utf-8", "replace")) < 0.7:
        found.append(
            {
                "kind": "binary",
                "confidence": "medium",
                "detail": "包含大量不可打印字节",
                "decoded_length": len(value),
            }
        )
    return found


def _hash_hint(value: str) -> Optional[Dict[str, Any]]:
    text = str(value or "").strip()
    compact = re.sub(r"[\s:,_-]", "", text)
    if not _HEX_RE.match(compact):
        return None
    algorithm = _HASH_LENGTHS.get(len(compact))
    if not algorithm:
        return None
    return {
        "length": len(compact),
        "algorithm": algorithm,
        "confidence": "length-only",
        "preview": compact[:24] + "...",
    }


def _bounded_inflate(value: bytes, wbits: int) -> Optional[Tuple[bytes, bytes]]:
    """Inflate one layer; return its bytes and the still-compressed remainder.

    ``None`` means the stream is truncated, corrupt, or expands past the cap.
    """
    inflater = zlib.decompressobj(wbits)
    try:
        output = inflater.decompress(value, MAX_DECOMPRESSED + 1)
    except zlib.error:
        return None
    if len(output) > MAX_DECOMPRESSED or not inflater.eof:
        return None
    return output, inflater.unused_data


def _gunzip(value: bytes) -> Optional[bytes]:
    """Gunzip every concatenated member, as ``gzip.decompress`` does."""
    parts: List[bytes] = []
    total = 0
    rest = value
    while rest:
        if not rest.startswith(b"\x1f\x8b"):
            return None  # trailing junk or a corrupt second member
        result = _bounded_inflate(rest, 16 + zlib.MAX_WBITS)
        if result is None:
            return None
        output, rest = result
        total += len(output)
        if total > MAX_DECOMPRESSED:
            return None
        parts.append(output)
    return b"".join(parts)


def _decompress(value: bytes) -> Optional[Tuple[bytes, str]]:
    if value.startswith(b"\x1f\x8b"):
        output = _gunzip(value)
        return (output, "gzip") if output is not None else None
    if value.startswith(b"\x78"):
        result = _bounded_inflate(value, zlib.MAX_WBITS)
        return (result[0], "zlib") if result is not None else None
    return None


def _automatic_layer(value: str) -> Optional[Tuple[str, bytes]]:
    if _URL_RE.search(value):
        decoded = unquote_to_bytes(value)
        if decoded != value.encode("utf-8", "replace"):
            return "url", decoded
    if _looks_hex(value):
        raw = _hex_bytes(value)
        if raw:
            return "hex", raw
    if _looks_base64(value) and len(value) >= 12:
        raw = _b64decode(value)
        if raw:
            return "base64", raw
    return None


def decode_layers(text: str, max_depth: int = 4) -> Dict[str, Any]:
    """Peel URL/hex/base64/gzip/zlib/JWT layers and keep every stage."""
    current, binary = _coerce_text(text)
    stages: List[Dict[str, Any]] = []
    final_bytes = current.encode("utf-8", "replace")
    stopped = "没有更多可识别编码"
    for _ in range(max(1, min(int(max_depth), 8))):
        stripped = current.strip()
        if not stripped:
            stopped = "内容为空"
            break
        if len(stripped) > MAX_INPUT:
            stopped = f"内容超过 {MAX_INPUT} 字节，停止"
            break
        jwt = _jwt_parts(stripped)
        if jwt:
            payload = json.dumps(jwt["payload"], ensure_ascii=False, indent=2)
            final_bytes = payload.encode("utf-8")
            stages.append(
                {
                    "encoding": "jwt",
                    "input_length": len(stripped),
                    "output_length": len(final_bytes),
                    "output_preview": _clip(payload, 400),
                    "binary": False,
                    "note": f"JWT alg={jwt['alg']}，仅解码 payload",
                }
            )
            current = payload
            stopped = "JWT payload 已解码"
            break
        layer = _automatic_layer(stripped)
        if layer is None:
            break
        encoding, raw = layer
        decompressed = _decompress(raw)
        if decompressed is not None:
            raw, compression = decompressed
            stages.append(
                {
                    "encoding": f"{encoding}+{compression}",
                    "input_length": len(stripped),
                    "output_length": len(raw),
                    "output_preview": _preview_bytes(raw, 160),
                    "binary": not _is_printable(raw),
                }
            )
        else:
            stages.append(
                {
                    "encoding": encoding,
                    "input_length": len(stripped),
                    "output_length": len(raw),
                    "output_preview": _preview_bytes(raw, 160),
                    "binary": not _is_printable(raw),
                }
            )
        final_bytes = raw
        if not _is_printable(raw):
            current = raw.hex(" ")
            stopped = f"{encoding} 解码后为二进制"
            break
        current = raw.decode("utf-8", "replace")
        if current == stripped:
            stopped = f"{encoding} 解码结果未变化"
            break
    else:
        stopped = f"达到最大深度 {max_depth}"

    printable = _is_printable(final_bytes)
    return {
        "ok": True,
        "stages": stages,
        "text": final_bytes.decode("utf-8", "replace") if printable else "",
        "hex": final_bytes.hex(),
        "base64": base64.b64encode(final_bytes).decode("ascii"),
        "printable": printable,
        "printable_ratio": round(printable_ratio(final_bytes), 3),
        "length": len(final_bytes),
        "stopped": stopped,
    }


def _candidate(path: str, value: str) -> Optional[Dict[str, Any]]:
    text = str(value or "").strip()
    if len(text) < 10 or text.startswith("-----BEGIN"):
        return None
    entry: Dict[str, Any] = {
        "path": path,
        "length": len(text),
        "entropy": round(shannon_entropy(text), 3),
        "preview": _clip(text, 120),
        "reasons": [],
    }
    score = 0
    b64_raw = _b64decode(text) if _looks_base64(text) else None
    hex_raw = _hex_bytes(text) if _looks_hex(text) else None
    jwt = _jwt_parts(text)
    if hex_raw is not None and len(hex_raw) >= 8:
        entry["encoding"] = "hex"
        entry["decoded_length"] = len(hex_raw)
        entry["decoded_entropy"] = round(shannon_entropy(hex_raw), 3)
        entry["decoded_preview"] = _preview_bytes(hex_raw, 64)
        entry["reasons"].append(f"hex 解码为 {len(hex_raw)} 字节")
        score += 2
        if len(hex_raw) >= 16 and shannon_entropy(hex_raw) >= 4.0:
            score += 2
            entry["reasons"].append("hex 解码后高熵")
        if len(hex_raw) % 16 == 0:
            entry["reasons"].append("长度与 AES/DES 分组对齐")
        hint = _hash_hint(text)
        if hint:
            entry["hash"] = hint
    elif b64_raw is not None and len(b64_raw) >= 8:
        entry["encoding"] = "base64"
        entry["decoded_length"] = len(b64_raw)
        entry["decoded_entropy"] = round(shannon_entropy(b64_raw), 3)
        entry["decoded_preview"] = _preview_bytes(b64_raw, 64)
        entry["printable"] = _is_printable(b64_raw)
        entry["reasons"].append(f"Base64 解码为 {len(b64_raw)} 字节")
        score += 2
        if not entry["printable"] or shannon_entropy(b64_raw) >= 4.5:
            score += 2
            entry["reasons"].append("解码后为二进制或高熵")
        if len(b64_raw) % 16 == 0:
            entry["reasons"].append("长度与 AES/DES 分组对齐")
    if jwt:
        entry["encoding"] = "jwt"
        entry["jwt"] = jwt
        entry["reasons"].append(f"JWT alg={jwt['alg'] or '?'}")
        score += 4
    if entry["entropy"] >= 4.7 and len(text) >= 24 and not entry.get("encoding"):
        score += 2
        entry["reasons"].append("字符串本身高熵")
    lowered = path.lower()
    if any(word in lowered for word in ("encrypt", "cipher", "secret", "token", "signature", "sign", "key", "iv", "nonce", "payload", "data")):
        score += 1
        entry["reasons"].append("字段名常见于加密/签名参数")
    hint = _hash_hint(text)
    if hint and "hash" not in entry:
        entry["hash"] = hint
    entry["score"] = score
    entry["suspected"] = score >= 3
    return entry


def _walk_json(value: Any, path: str, fields: List[Dict[str, Any]], depth: int = 0) -> None:
    if depth > 6 or len(fields) >= 200:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}" if path != "$" else f"$.{key}"
            _walk_json(child, child_path, fields, depth + 1)
    elif isinstance(value, list):
        for index, child in enumerate(value[:50]):
            _walk_json(child, f"{path}[{index}]", fields, depth + 1)
    elif isinstance(value, str):
        candidate = _candidate(path, value)
        if candidate is not None:
            fields.append(candidate)


def analyze_payload(data: Any, content_type: str = "", max_candidates: int = MAX_CANDIDATES) -> Dict[str, Any]:
    """Inspect a request/response body or a single parameter value."""
    text, binary = _coerce_text(data)
    stripped = text.strip()
    if not stripped:
        return {
            "ok": True,
            "kind": "empty",
            "summary": "空内容",
            "length": 0,
            "entropy": 0.0,
            "detections": [],
            "fields": [],
            "jwt": None,
            "hashes": [],
            "notes": [],
        }

    kind = "binary" if binary else "text"
    fields: List[Dict[str, Any]] = []
    jwt: Optional[Dict[str, Any]] = None
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
        if isinstance(parsed, (dict, list)):
            kind = "json"
            _walk_json(parsed, "$", fields)
    if kind != "json" and (content_type.lower().find("x-www-form-urlencoded") >= 0 or re.match(r"^[\w.%-]+=[^&]*(&[\w.%-]+=[^&]*)+$", stripped)):
        kind = "form"
        for index, (name, value) in enumerate(parse_qsl(stripped, keep_blank_values=True)):
            candidate = _candidate(f"$.{name or index}", value)
            if candidate is not None:
                fields.append(candidate)
    if kind in ("text", "binary"):
        jwt = _jwt_parts(stripped)
        if jwt:
            kind = "jwt"
    if jwt is None:
        jwt = _jwt_parts(stripped)

    detections = detect_encodings(stripped)
    chain = decode_layers(stripped)
    hashes: List[Dict[str, Any]] = []
    direct_hash = _hash_hint(stripped)
    if direct_hash:
        hashes.append({"path": "$", **direct_hash})
    for entry in fields:
        hint = entry.get("hash")
        if hint:
            hashes.append({"path": entry["path"], **hint})

    if jwt is None:
        for entry in fields:
            if entry.get("jwt"):
                jwt = entry["jwt"]
                break
    fields.sort(key=lambda item: (not item.get("suspected", False), -item.get("score", 0), item["path"]))
    shown = fields[: max(1, int(max_candidates))]
    suspected = [item for item in shown if item.get("suspected")]
    notes: List[str] = []
    for item in suspected[:6]:
        decoded = item.get("decoded_length")
        if decoded:
            aligned = "，长度与 16 字节分组对齐" if decoded % 16 == 0 else ""
            notes.append(f"{item['path']} 解码后 {decoded} 字节{aligned}；可尝试 AES-CBC/ECB。")
        elif item.get("encoding") == "jwt":
            notes.append(f"{item['path']} 是 JWT；先解码 claims，再验证签名。")
    if kind == "json" and not suspected:
        notes.append("JSON 未发现明显加密字段；可检查短字段、数字数组或非标准编码。")

    summary_parts = [kind.upper()]
    if suspected:
        summary_parts.append(f"{len(suspected)} 个疑似加密字段")
    elif detections:
        summary_parts.append(", ".join(item["kind"] for item in detections[:3]))
    summary_parts.append(f"长度 {len(stripped)}")
    summary_parts.append(f"熵 {shannon_entropy(stripped):.2f}")
    return {
        "ok": True,
        "kind": kind,
        "summary": " · ".join(summary_parts),
        "length": len(stripped),
        "entropy": round(shannon_entropy(stripped), 3),
        "printable_ratio": round(printable_ratio(stripped.encode("utf-8", "replace")), 3),
        "detections": detections,
        "encoding_chain": chain["stages"],
        "chain_text": chain["text"] if chain["stages"] else "",
        "chain_stopped": chain["stopped"] if chain["stages"] else "",
        "jwt": jwt,
        "fields": shown,
        "candidate_count": len(fields),
        "hashes": hashes[:12],
        "notes": notes,
    }


def format_analysis(result: Dict[str, Any]) -> str:
    """Human-readable block used by the GUI and MCP text clients."""
    if not result.get("ok"):
        return f"失败: {result.get('error', '未知错误')}"
    lines = [f"摘要: {result.get('summary', '')}"]
    if result.get("length"):
        lines.append(
            f"原始 {result['length']} 字符 · 熵 {result.get('entropy', 0):.2f} · "
            f"可打印 {result.get('printable_ratio', 0):.0%}"
        )
    detections = result.get("detections") or []
    if detections:
        lines.append("编码特征:")
        for item in detections:
            lines.append(f"  - {item.get('kind')} [{item.get('confidence')}] {item.get('detail', '')}")
            if item.get("preview"):
                lines.append(f"    预览: {_clip(str(item['preview']), 200)}")
    chain = result.get("encoding_chain") or []
    if chain:
        lines.append("解码链:")
        for index, stage in enumerate(chain, 1):
            lines.append(
                f"  {index}. {stage.get('encoding')}  {stage.get('input_length')} -> "
                f"{stage.get('output_length')} 字节  {stage.get('note', '')}"
            )
            if stage.get("output_preview"):
                lines.append(f"     预览: {_clip(str(stage['output_preview']), 220)}")
        if result.get("chain_stopped"):
            lines.append(f"  停止: {result['chain_stopped']}")
    jwt = result.get("jwt")
    if jwt:
        lines.append(
            f"JWT: alg={jwt.get('alg') or '?'} typ={jwt.get('typ') or '?'} "
            f"kid={jwt.get('kid') or '-'}"
        )
        lines.append("  claims: " + _clip(json.dumps(jwt.get("payload", {}), ensure_ascii=False), 500))
    fields = result.get("fields") or []
    if fields:
        lines.append(f"字段候选: {result.get('candidate_count', len(fields))} 个，显示 {len(fields)} 个")
        for item in fields:
            flag = "疑似" if item.get("suspected") else "普通"
            lines.append(
                f"  [{flag}] {item['path']}  {item['length']} 字符  熵 {item['entropy']:.2f}  "
                f"{item.get('encoding') or '-'}"
            )
            if item.get("decoded_length"):
                lines.append(
                    f"     解码 {item['decoded_length']} 字节 · 熵 {item.get('decoded_entropy', 0):.2f} · "
                    f"{item.get('decoded_preview', '')}"
                )
            if item.get("reasons"):
                lines.append("     " + "；".join(item["reasons"][:5]))
    hashes = result.get("hashes") or []
    if hashes:
        lines.append("哈希提示（仅按长度判断）:")
        for item in hashes:
            lines.append(f"  {item['path']}: {item['algorithm']}  {item.get('preview', '')}")
    notes = result.get("notes") or []
    if notes:
        lines.append("建议:")
        for note in notes:
            lines.append(f"  - {note}")
    return "\n".join(lines)


_ALGO_ALIASES = {
    "AES": "AES",
    "DES": "DES",
    "DES3": "3DES",
    "3DES": "3DES",
    "TRIPLEDES": "3DES",
    "DESEDE": "3DES",
    "RC4": "RC4",
    "ARC4": "RC4",
    "XOR": "XOR",
    "RSA": "RSA",
}

_MODE_ALIASES = {
    "CBC": "CBC",
    "ECB": "ECB",
    "CTR": "CTR",
    "CFB": "CFB",
    "OFB": "OFB",
    "GCM": "GCM",
    "NONE": "",
}


def parse_cipher_spec(algorithm: str = "AES", mode: str = "", padding: str = "") -> Dict[str, str]:
    """Normalize Android/OpenSSL spellings such as AES/CBC/PKCS5Padding."""
    raw = str(algorithm or "AES").strip()
    parts = [part.strip() for part in raw.split("/") if part.strip()]
    if parts:
        raw = parts[0]
    if len(parts) > 1 and not mode:
        mode = parts[1]
    if len(parts) > 2 and not padding:
        padding = parts[2]

    match = re.match(r"^([A-Za-z0-9]+)(?:-(\d+))?(?:-([A-Za-z0-9]+))?$", raw)
    if match:
        raw = match.group(1)
        if match.group(3) and not mode:
            mode = match.group(3)
    algo = _ALGO_ALIASES.get(raw.upper())
    if algo is None:
        raise CryptoError(f"不支持的算法: {algorithm}")
    mode_key = str(mode or "").strip().upper()
    mode_normalized = "" if not mode_key else _MODE_ALIASES.get(mode_key)
    if mode_normalized is None:
        raise CryptoError(f"不支持的模式: {mode}")
    padding_normalized = str(padding or "").strip().lower().replace("-", "").replace("_", "")
    if not padding_normalized:
        padding_normalized = "none" if algo in ("RC4", "XOR") else ("oaep-sha256" if algo == "RSA" else "pkcs7")
    if padding_normalized in ("pkcs5padding", "pkcs5", "pkcs7padding", "pkcs7"):
        padding_normalized = "pkcs7"
    elif padding_normalized in ("nopadding", "none", "raw"):
        padding_normalized = "none"
    elif padding_normalized in ("zero", "zeropadding", "zeros"):
        padding_normalized = "zero"
    elif padding_normalized in ("pkcs1padding", "pkcs1v15", "rsapkcs1"):
        padding_normalized = "pkcs1v15"
    elif "oaep" in padding_normalized:
        padding_normalized = "oaep-sha1" if "sha1" in padding_normalized else "oaep-sha256"
    elif algo == "RSA":
        padding_normalized = "oaep-sha256"
    if not mode_normalized:
        mode_normalized = "ECB" if algo in ("DES", "3DES", "RSA") else ("CBC" if algo == "AES" else "")
    return {
        "algorithm": algo,
        "mode": mode_normalized,
        "padding": padding_normalized,
        "raw": raw,
    }


def _expected_lengths(algorithm: str, kind: str, mode: str) -> List[int]:
    if kind == "tag":
        return []
    if kind == "key":
        return {
            "AES": [16, 24, 32],
            "DES": [8],
            "3DES": [16, 24],
            "RC4": [],
            "XOR": [],
            "RSA": [],
        }.get(algorithm, [])
    if mode == "GCM":
        return [12]
    if mode in ("ECB", ""):
        return [0]
    return [8] if algorithm in ("DES", "3DES") else [16]


def _parse_material(
    value: str,
    encoding: str,
    algorithm: str,
    kind: str,
    mode: str,
) -> Tuple[bytes, str, List[str]]:
    raw = str(value or "").strip()
    if not raw:
        raise CryptoError(f"{'密钥' if kind == 'key' else 'IV'}为空")
    fmt = str(encoding or "auto").lower()
    if fmt in ("text", "utf8", "utf-8"):
        fmt = "utf8"
    if fmt not in ("auto", "hex", "base64", "utf8", "pem"):
        raise CryptoError(f"未知的 {kind} 编码: {encoding}")
    if fmt == "auto":
        lowered = raw.lower()
        if lowered.startswith("hex:"):
            fmt, raw = "hex", raw[4:]
        elif lowered.startswith("base64:"):
            fmt, raw = "base64", raw[7:]
        elif lowered.startswith("utf8:"):
            fmt, raw = "utf8", raw[5:]
        elif raw.startswith("-----BEGIN"):
            fmt = "pem"
    if fmt == "pem":
        return raw.encode("utf-8"), "pem", []

    warnings: List[str] = []
    if fmt == "hex":
        decoded = _hex_bytes(raw)
        if decoded is None:
            raise CryptoError(f"{kind} 不是合法十六进制")
        return decoded, "hex", warnings
    if fmt == "base64":
        decoded = _b64decode(raw)
        if decoded is None:
            raise CryptoError(f"{kind} 不是合法 Base64")
        return decoded, "base64", warnings
    if fmt == "utf8":
        return raw.encode("utf-8"), "utf8", warnings

    expected = _expected_lengths(algorithm, kind, mode)
    candidates: List[Tuple[bytes, str]] = []
    hex_raw = _hex_bytes(raw) if _looks_hex(raw) else None
    b64_raw = _b64decode(raw) if _looks_base64(raw) else None
    utf8_raw = raw.encode("utf-8")
    if hex_raw:
        candidates.append((hex_raw, "hex"))
    if b64_raw:
        candidates.append((b64_raw, "base64"))
    candidates.append((utf8_raw, "utf8"))
    chosen: Optional[Tuple[bytes, str]] = None
    for candidate in candidates:
        if not expected or len(candidate[0]) in expected:
            chosen = candidate
            break
    if chosen is None:
        chosen = candidates[0]
        warnings.append(
            f"{kind} 自动识别为 {chosen[1]}，长度 {len(chosen[0])} 字节不在预期 "
            f"{expected or '任意'}；如不对请显式指定 {kind}_format"
        )
        return chosen[0], chosen[1], warnings
    if len(candidates) > 1:
        warnings.append(f"{kind} 自动识别为 {chosen[1]} ({len(chosen[0])} 字节)")
    return chosen[0], chosen[1], warnings


def _decode_input(data: str, input_format: str) -> Tuple[bytes, str, List[str]]:
    text = str(data or "").strip()
    fmt = str(input_format or "auto").lower()
    warnings: List[str] = []
    if fmt in ("text", "utf8", "utf-8"):
        return text.encode("utf-8"), "utf8", warnings
    if fmt == "hex":
        decoded = _hex_bytes(text)
        if decoded is None:
            raise CryptoError("输入不是合法十六进制")
        return decoded, "hex", warnings
    if fmt == "base64":
        decoded = _b64decode(text)
        if decoded is None:
            raise CryptoError("输入不是合法 Base64")
        return decoded, "base64", warnings
    if fmt == "url":
        return unquote_to_bytes(text), "url", warnings
    if fmt not in ("", "auto"):
        raise CryptoError(f"未知的输入编码: {input_format}")
    if text.startswith('"') and text.endswith('"'):
        try:
            text = json.loads(text)
        except ValueError:
            pass
    lowered = text.lower()
    if lowered.startswith("hex:"):
        decoded = _hex_bytes(text[4:])
        if decoded is not None:
            return decoded, "hex", warnings
    if lowered.startswith("base64:"):
        decoded = _b64decode(text[7:])
        if decoded is not None:
            return decoded, "base64", warnings
    if _URL_RE.search(text):
        decoded = unquote_to_bytes(text)
        if decoded != text.encode("utf-8", "replace"):
            return decoded, "url", warnings
    if _looks_hex(text):
        decoded = _hex_bytes(text)
        if decoded:
            return decoded, "hex", warnings
    if _looks_base64(text) and len(text) >= 12:
        decoded = _b64decode(text)
        if decoded:
            return decoded, "base64", warnings
    return text.encode("utf-8"), "utf8", warnings


def _backend():
    try:
        from Crypto.Cipher import AES, ARC4, DES, DES3  # type: ignore
        from Crypto.Util.Padding import pad, unpad  # type: ignore
    except ImportError as exc:
        raise CryptoError("未安装 pycryptodome，无法执行真实加解密；请 pip install pycryptodome") from exc
    return AES, ARC4, DES, DES3, pad, unpad


def _pad_or_unpad(action: str, data: bytes, padding: str, block_size: int) -> bytes:
    if padding in ("none", ""):
        return data
    _, _, _, _, pad, unpad = _backend()
    if action == "encrypt":
        if padding == "pkcs7":
            return pad(data, block_size)
        if padding == "zero":
            remainder = len(data) % block_size
            return data + (b"\x00" * (block_size - remainder) if remainder else b"")
        raise CryptoError(f"不支持的填充: {padding}")
    if padding == "pkcs7":
        try:
            return unpad(data, block_size)
        except ValueError as exc:
            raise CryptoError("PKCS7 去填充失败：密钥/IV/模式可能不对，或填充应为 none") from exc
    if padding == "zero":
        return data.rstrip(b"\x00")
    raise CryptoError(f"不支持的填充: {padding}")


def _symmetric(
    action: str,
    data: bytes,
    spec: Dict[str, str],
    key: str,
    iv: str,
    key_format: str,
    iv_format: str,
    tag: str,
    tag_format: str,
    aad: str,
) -> Dict[str, Any]:
    AES, ARC4, DES, DES3, _, _ = _backend()
    algo = spec["algorithm"]
    mode = spec["mode"]
    padding = spec["padding"]
    key_bytes, key_fmt, warnings = _parse_material(key, key_format, algo, "key", mode)
    if algo == "AES" and len(key_bytes) not in (16, 24, 32):
        raise CryptoError(f"AES 密钥必须是 16/24/32 字节，当前 {len(key_bytes)}")
    if algo == "DES" and len(key_bytes) != 8:
        raise CryptoError(f"DES 密钥必须是 8 字节，当前 {len(key_bytes)}")
    if algo == "3DES" and len(key_bytes) not in (16, 24):
        raise CryptoError(f"3DES 密钥必须是 16/24 字节，当前 {len(key_bytes)}")
    if algo == "RC4" and not key_bytes:
        raise CryptoError("RC4 密钥不能为空")

    if algo == "RC4":
        if action == "encrypt":
            out = ARC4.new(key_bytes).encrypt(data)
        else:
            out = ARC4.new(key_bytes).decrypt(data)
        return {
            "output": out,
            "key_format": key_fmt,
            "iv_format": "",
            "warnings": warnings,
            "padding_used": "none",
            "tag": b"",
        }

    block_size = 8 if algo in ("DES", "3DES") else 16
    mode_upper = mode or "CBC"
    if mode_upper == "GCM" and algo != "AES":
        raise CryptoError("GCM 仅支持 AES")
    iv_bytes = b""
    iv_fmt = ""
    if mode_upper != "ECB":
        if not str(iv or "").strip():
            if action == "encrypt" and mode_upper == "GCM":
                iv_bytes = os.urandom(12)
                iv_fmt = "random"
                warnings.append("未提供 GCM nonce，已生成 12 字节随机 nonce；解密时必须使用返回值中的 iv")
            else:
                raise CryptoError(f"{mode_upper} 模式需要 IV/nonce")
        else:
            iv_bytes, iv_fmt, iv_warnings = _parse_material(iv, iv_format, algo, "iv", mode_upper)
            warnings.extend(iv_warnings)
            expected_iv = _expected_lengths(algo, "iv", mode_upper)
            if expected_iv and len(iv_bytes) not in expected_iv:
                raise CryptoError(
                    f"{mode_upper} 的 IV 应为 {expected_iv} 字节，当前 {len(iv_bytes)}"
                )

    if mode_upper == "ECB":
        cipher_mode = AES.MODE_ECB if algo == "AES" else (DES.MODE_ECB if algo == "DES" else DES3.MODE_ECB)
        cipher = (AES if algo == "AES" else DES if algo == "DES" else DES3).new(key_bytes, cipher_mode)
    elif mode_upper == "CBC":
        cipher_mode = AES.MODE_CBC if algo == "AES" else (DES.MODE_CBC if algo == "DES" else DES3.MODE_CBC)
        cipher = (AES if algo == "AES" else DES if algo == "DES" else DES3).new(key_bytes, cipher_mode, iv=iv_bytes)
    elif mode_upper == "CTR":
        if algo != "AES":
            raise CryptoError("CTR 仅支持 AES")
        cipher = AES.new(key_bytes, AES.MODE_CTR, nonce=b"", initial_value=iv_bytes)
    elif mode_upper == "CFB":
        cipher_mode = AES.MODE_CFB if algo == "AES" else (DES.MODE_CFB if algo == "DES" else DES3.MODE_CFB)
        cipher = (AES if algo == "AES" else DES if algo == "DES" else DES3).new(
            key_bytes, cipher_mode, iv=iv_bytes, segment_size=block_size * 8
        )
    elif mode_upper == "OFB":
        cipher_mode = AES.MODE_OFB if algo == "AES" else (DES.MODE_OFB if algo == "DES" else DES3.MODE_OFB)
        cipher = (AES if algo == "AES" else DES if algo == "DES" else DES3).new(key_bytes, cipher_mode, iv=iv_bytes)
    elif mode_upper == "GCM":
        tag_bytes = b""
        if action == "decrypt":
            if not str(tag or "").strip():
                raise CryptoError("GCM 解密需要 tag（Base64 或 hex）")
            tag_bytes, _, tag_warnings = _parse_material(tag, tag_format, algo, "tag", mode_upper)
            warnings.extend(tag_warnings)
            if not 4 <= len(tag_bytes) <= 16:
                raise CryptoError(f"GCM tag 长度应为 4-16 字节，当前 {len(tag_bytes)}")
        cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=iv_bytes, mac_len=len(tag_bytes) or 16)
        if aad:
            cipher.update(str(aad).encode("utf-8"))
    else:
        raise CryptoError(f"不支持的 AES/DES 模式: {mode_upper}")

    if action == "encrypt":
        if mode_upper in ("GCM", "CTR", "CFB", "OFB"):
            out = cipher.encrypt(data)
        else:
            out = cipher.encrypt(_pad_or_unpad(action, data, padding, block_size))
        tag_bytes = cipher.digest() if mode_upper == "GCM" else b""
    else:
        if mode_upper == "GCM":
            try:
                out = cipher.decrypt_and_verify(data, tag_bytes)
            except ValueError as exc:
                raise CryptoError("GCM 校验失败：密钥、nonce、AAD 或 tag 不对") from exc
        else:
            out = cipher.decrypt(data)
            if mode_upper not in ("CTR", "CFB", "OFB"):
                out = _pad_or_unpad(action, out, padding, block_size)
        tag_bytes = b""
    return {
        "output": out,
        "key_format": key_fmt,
        "iv_format": iv_fmt,
        "iv_bytes": iv_bytes,
        "warnings": warnings,
        "padding_used": padding,
        "tag": tag_bytes,
        "tag_format": "hex",
        "key_bytes": len(key_bytes),
    }


def _rsa(
    action: str,
    data: bytes,
    spec: Dict[str, str],
    key: str,
) -> Dict[str, Any]:
    try:
        from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5  # type: ignore
        from Crypto.Hash import SHA1, SHA256  # type: ignore
        from Crypto.PublicKey import RSA  # type: ignore
    except ImportError as exc:
        raise CryptoError("未安装 pycryptodome，无法执行 RSA") from exc
    if not str(key or "").strip():
        raise CryptoError("RSA 需要 public/private PEM 密钥")
    try:
        rsa_key = RSA.import_key(str(key).strip())
    except (ValueError, IndexError, TypeError) as exc:
        raise CryptoError(f"RSA 密钥解析失败: {exc}") from exc
    padding = spec["padding"]
    used = padding
    if action == "encrypt":
        try:
            if padding == "pkcs1v15":
                out = PKCS1_v1_5.new(rsa_key).encrypt(data)
            elif padding == "oaep-sha1":
                out = PKCS1_OAEP.new(rsa_key, hashAlgo=SHA1).encrypt(data)
            else:
                out = PKCS1_OAEP.new(rsa_key, hashAlgo=SHA256).encrypt(data)
        except ValueError as exc:
            raise CryptoError(f"RSA 加密失败（明文过长或公钥不匹配）: {exc}") from exc
        return {"output": out, "warnings": [], "padding_used": used, "tag": b""}

    if not rsa_key.has_private():
        raise CryptoError("RSA 解密需要私钥 PEM")
    attempts = []
    if padding == "pkcs1v15":
        attempts = [("pkcs1v15", PKCS1_v1_5.new(rsa_key))]
    elif padding == "oaep-sha1":
        attempts = [("oaep-sha1", PKCS1_OAEP.new(rsa_key, hashAlgo=SHA1))]
    else:
        attempts = [
            ("oaep-sha256", PKCS1_OAEP.new(rsa_key, hashAlgo=SHA256)),
            ("oaep-sha1", PKCS1_OAEP.new(rsa_key, hashAlgo=SHA1)),
            ("pkcs1v15", PKCS1_v1_5.new(rsa_key)),
        ]
    errors = []
    for name, cipher in attempts:
        try:
            result = cipher.decrypt(data)
            return {
                "output": result,
                "warnings": [] if name == padding else [f"请求的 {padding} 失败，改用 {name}"],
                "padding_used": name,
                "tag": b"",
            }
        except (ValueError, TypeError) as exc:
            errors.append(f"{name}: {exc}")
    raise CryptoError("RSA 解密失败；尝试: " + "；".join(errors))


def _xor_transform(action: str, data: bytes, key: str, key_format: str) -> Dict[str, Any]:
    key_bytes, fmt, warnings = _parse_material(key, key_format, "XOR", "key", "")
    if not key_bytes:
        raise CryptoError("XOR 密钥不能为空")
    output = bytes(byte ^ key_bytes[index % len(key_bytes)] for index, byte in enumerate(data))
    return {
        "output": output,
        "warnings": warnings,
        "padding_used": "none",
        "tag": b"",
        "key_format": fmt,
        "key_bytes": len(key_bytes),
    }


def _encode_output(value: bytes, fmt: str) -> Dict[str, Any]:
    printable = _is_printable(value)
    result: Dict[str, Any] = {
        "hex": value.hex(),
        "base64": base64.b64encode(value).decode("ascii"),
        "text": value.decode("utf-8", "replace") if printable else "",
        "printable": printable,
        "binary": not printable,
    }
    if fmt in ("base64", "b64"):
        result["output"] = result["base64"]
    elif fmt == "hex":
        result["output"] = result["hex"]
    else:
        result["output"] = result["text"] if printable else result["base64"]
    return result


def transform_payload(
    data: Any,
    action: str = "decrypt",
    algorithm: str = "AES",
    mode: str = "CBC",
    padding: str = "pkcs7",
    key: str = "",
    key_format: str = "auto",
    iv: str = "",
    iv_format: str = "auto",
    input_format: str = "",
    output_format: str = "",
    tag: str = "",
    tag_format: str = "auto",
    aad: str = "",
    max_output: int = 4 * 1024 * 1024,
) -> Dict[str, Any]:
    """Analyze, decode, encrypt or decrypt one payload.

    Returns a JSON-safe dict.  Errors are returned as ``{"ok": False, ...}``
    instead of raising so the GUI can show them without a traceback.
    """
    action = str(action or "decrypt").strip().lower()
    try:
        if action in ("analyze", "analysis", "scan"):
            return analyze_payload(data)
        if action in ("decode", "auto_decode", "autodecode"):
            result = decode_layers(_coerce_text(data)[0])
            result["action"] = "decode"
            result["output"] = result.get("text") or result.get("base64", "")
            return result
        if action not in ("encrypt", "decrypt"):
            raise CryptoError(f"未知操作: {action}")
        spec = parse_cipher_spec(algorithm, mode, padding)
        if not str(data or "").strip():
            raise CryptoError("输入为空")
        if spec["algorithm"] == "RSA":
            input_bytes, input_fmt, warnings = _decode_input(str(data), input_format or "auto")
            result = _rsa(action, input_bytes, spec, key)
        elif spec["algorithm"] == "XOR":
            input_bytes, input_fmt, warnings = _decode_input(str(data), input_format or "auto")
            result = _xor_transform(action, input_bytes, key, key_format)
        else:
            default_input = "auto" if action == "decrypt" else "text"
            input_bytes, input_fmt, warnings = _decode_input(str(data), input_format or default_input)
            result = _symmetric(
                action,
                input_bytes,
                spec,
                key,
                iv,
                key_format,
                iv_format,
                tag,
                tag_format,
                aad,
            )
        output_bytes = result["output"]
        truncated = len(output_bytes) > max(1, int(max_output))
        if truncated:
            output_bytes = output_bytes[: max(1, int(max_output))]
        encoded = _encode_output(output_bytes, output_format or ("base64" if action == "encrypt" else "text"))
        payload: Dict[str, Any] = {
            "ok": True,
            "action": action,
            "algorithm": spec["algorithm"],
            "mode": spec["mode"],
            "padding": spec["padding"],
            "padding_used": result.get("padding_used", spec["padding"]),
            "input_bytes": len(input_bytes),
            "output_bytes": len(result["output"]),
            "truncated": truncated,
            "input_format": input_fmt,
            "key_format": result.get("key_format", ""),
            "iv_format": result.get("iv_format", ""),
            "output_format": output_format or ("base64" if action == "encrypt" else "text"),
            "warnings": list(dict.fromkeys([*warnings, *result.get("warnings", [])])),
            "text": encoded["text"],
            "hex": encoded["hex"],
            "base64": encoded["base64"],
            "output": encoded["output"],
            "printable": encoded["printable"],
            "binary": encoded["binary"],
        }
        if result.get("tag"):
            payload["tag"] = result["tag"].hex()
            payload["tag_format"] = "hex"
        if spec["algorithm"] == "AES" and spec["mode"] == "GCM" and result.get("iv_bytes"):
            payload["iv"] = result["iv_bytes"].hex()
            payload["iv_format"] = "hex"
        return payload
    except CryptoError as exc:
        return {"ok": False, "action": action, "error": str(exc)}
    except (ValueError, TypeError) as exc:
        return {"ok": False, "action": action, "error": f"参数错误: {exc}"}


