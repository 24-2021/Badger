"""Dynamic crypto correlation for Badger.

The MITM proxy stores HTTP bodies and ``crypto_trace.js`` emits the key, IV,
algorithm and bytes used by Java ``Cipher``/``Mac`` calls.  This module joins
those two streams:

* find the Frida crypto event that produced an encrypted request/response
  body (JSON field, form field, Base64/hex body or binary body),
* decrypt that body with the captured key/IV/tag,
* optionally re-encrypt a modified plaintext and put it back into the original
  JSON/form body for replay.

Everything is local and deterministic.  Only data explicitly supplied by the
caller is inspected; no network request is made and no app code is executed.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, unquote_to_bytes, urlencode

from .crypto_tools import analyze_payload, transform_payload


SCHEMA = "badger.dynamic_crypto.v1"
MAX_BODY = 2 * 1024 * 1024
MAX_EVENTS = 1000
MAX_MATCHES = 40
MAX_EVENT_BYTES = 1024 * 1024
MAX_PREVIEW = 2000

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_URL_ESCAPE_RE = re.compile(r"%[0-9a-fA-F]{2}")
_JSON_PATH_RE = re.compile(r"\.([^.\[]+)|\[(\d+)\]")


def _clip(text: str, limit: int = MAX_PREVIEW) -> str:
    value = str(text or "")
    if len(value) <= limit:
        return value
    return value[:limit] + f"...(共 {len(value)} 字符)"


def _preview_bytes(data: bytes, limit: int = 96) -> str:
    if not data:
        return "<empty>"
    try:
        text = data.decode("utf-8")
        printable = sum(1 for char in text if char.isprintable() or char in "\n\r\t")
        if text and printable / len(text) >= 0.85:
            return _clip(text, limit)
    except UnicodeDecodeError:
        pass
    value = data[:limit].hex(" ")
    if len(data) > limit:
        value += f" ... ({len(data)} bytes)"
    return value


def _hex_bytes(value: Any) -> Optional[bytes]:
    text = re.sub(r"\s+", "", str(value or ""))
    if text.lower().startswith("hex:"):
        text = text[4:]
    if len(text) < 2 or len(text) % 2:
        return None
    if not _HEX_RE.fullmatch(text):
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


def _b64_bytes(value: Any) -> Optional[bytes]:
    text = re.sub(r"\s+", "", str(value or ""))
    lowered = text.lower()
    if lowered.startswith("base64:"):
        text = text[7:]
    if text.startswith("data:") and ";base64," in text:
        text = text.split(";base64,", 1)[1]
    if len(text) < 8 or len(text) % 4 == 1:
        return None
    if not (_B64_RE.fullmatch(text) or _B64URL_RE.fullmatch(text)):
        return None
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    for altchars in (None, b"-_"):
        try:
            decoded = base64.b64decode(padded, altchars=altchars, validate=True)
            if decoded:
                return decoded
        except (ValueError, TypeError, binascii.Error):
            continue
    return None


def _decode_value(value: str) -> List[Tuple[str, bytes]]:
    """Return normalized (encoding, bytes) variants for one scalar value."""
    text = str(value or "")
    if not text or len(text) > MAX_BODY:
        return []
    variants: List[Tuple[str, bytes]] = []
    seen = set()

    def add(encoding: str, raw: Optional[bytes]) -> None:
        if not raw or len(raw) > MAX_BODY:
            return
        key = (encoding, len(raw), raw[:48])
        if key in seen:
            return
        seen.add(key)
        variants.append((encoding, raw))

    add("utf8", text.encode("utf-8", "replace"))
    add("hex", _hex_bytes(text))
    add("base64", _b64_bytes(text))
    if _URL_ESCAPE_RE.search(text):
        try:
            add("url", unquote_to_bytes(text))
        except (ValueError, UnicodeError):
            pass
    return variants


def _json_strings(value: Any, path: str, out: List[Tuple[str, str]], depth: int = 0) -> None:
    if depth > 8 or len(out) >= 240:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}" if path != "$" else f"$.{key}"
            _json_strings(child, child_path, out, depth + 1)
    elif isinstance(value, list):
        for index, child in enumerate(value[:80]):
            _json_strings(child, f"{path}[{index}]", out, depth + 1)
    elif isinstance(value, str):
        out.append((path, value))


def _body_candidates(body: str, content_type: str = "") -> List[Dict[str, Any]]:
    """Collect encrypted-looking values without throwing away the path/encoding."""
    text = str(body or "")
    if not text.strip():
        return []
    if len(text) > MAX_BODY:
        text = text[:MAX_BODY]
    values: List[Tuple[str, str]] = []
    stripped = text.strip()
    parsed_json = None
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed_json = json.loads(stripped)
        except ValueError:
            parsed_json = None
    if isinstance(parsed_json, (dict, list)):
        _json_strings(parsed_json, "$", values)
    elif content_type.lower().find("x-www-form-urlencoded") >= 0 or (
        "=" in stripped and "&" in stripped and len(stripped) < MAX_BODY
    ):
        for index, (name, value) in enumerate(parse_qsl(stripped, keep_blank_values=True)):
            values.append((f"$.{name or index}", value))
    else:
        values.append(("$", text))

    candidates: List[Dict[str, Any]] = []
    seen = set()
    for path, value in values:
        for encoding, raw in _decode_value(value):
            key = (path, encoding, len(raw), raw[:48])
            if key in seen:
                continue
            seen.add(key)
            candidates.append(
                {
                    "path": path,
                    "encoding": encoding,
                    "value": value,
                    "bytes": raw,
                    "length": len(raw),
                }
            )
    candidates.sort(key=lambda item: (-len(item["bytes"]), item["path"], item["encoding"]))
    return candidates


def _event_bytes(event: Dict[str, Any], field: str) -> bytes:
    value = event.get(f"{field}_hex")
    raw = _hex_bytes(value)
    if raw is None:
        return b""
    return raw[:MAX_EVENT_BYTES]


def _is_relevant_event(event: Dict[str, Any]) -> bool:
    return bool(
        event.get("op")
        or event.get("input_hex")
        or event.get("output_hex")
        or event.get("key_hex")
    )


def _event_opmode(event: Dict[str, Any]) -> str:
    value = str(event.get("opmode") or "").strip().upper()
    if value in ("ENCRYPT", "DECRYPT", "WRAP", "UNWRAP"):
        return value
    op = str(event.get("op") or "").lower()
    if "decrypt" in op or "dec_" in op:
        return "DECRYPT"
    if "encrypt" in op or "enc_" in op:
        return "ENCRYPT"
    return ""


def _event_spec(event: Dict[str, Any]) -> Dict[str, str]:
    raw = str(event.get("algorithm") or event.get("algorithm_name") or "AES").strip()
    parts = [part.strip() for part in raw.split("/") if part.strip()]
    algorithm = parts[0] if parts else "AES"
    mode = str(event.get("mode") or "").strip()
    padding = str(event.get("padding") or "").strip()
    if len(parts) > 1 and not mode:
        mode = parts[1]
    if len(parts) > 2 and not padding:
        padding = parts[2]
    return {
        "raw": raw,
        "algorithm": algorithm,
        "mode": mode,
        "padding": padding,
    }


def _confidence(relation: str, event: Dict[str, Any]) -> int:
    score = {"exact": 100, "prefix": 88, "embedded": 82, "text": 70}.get(relation, 50)
    if event.get("key_hex"):
        score += 3
    if not event.get("mode") and "/" not in str(event.get("algorithm") or ""):
        score -= 5
    return max(1, min(100, score))


def _relation(candidate: bytes, event_bytes: bytes) -> Tuple[str, int]:
    if len(candidate) < 8 or len(event_bytes) < 8:
        return "", 0
    if candidate == event_bytes:
        return "exact", 0
    if len(event_bytes) >= 16 and candidate.startswith(event_bytes):
        return "prefix", 0
    if len(event_bytes) >= 16 and event_bytes.startswith(candidate):
        return "prefix", 0
    if len(event_bytes) >= 24 and len(candidate) >= len(event_bytes):
        offset = candidate.find(event_bytes)
        if offset >= 0:
            return "embedded", offset
    return "", 0


def _event_best_match(
    event: Dict[str, Any],
    candidate: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    opmode = _event_opmode(event)
    best: Optional[Dict[str, Any]] = None
    for field in ("output", "input"):
        event_bytes = _event_bytes(event, field)
        relation, offset = _relation(candidate["bytes"], event_bytes)
        if not relation:
            continue
        action = "decrypt"
        plaintext_field = ""
        if field == "output" and opmode == "DECRYPT":
            action = "plaintext"
            plaintext_field = "output"
        elif field == "input" and opmode == "DECRYPT" and event.get("output_hex"):
            # The body is ciphertext and the hook already recorded the
            # plaintext returned by Cipher.doFinal.
            action = "plaintext"
            plaintext_field = "output"
        elif field == "input" and opmode != "DECRYPT":
            # A body equal to Cipher input is usually the pre-encryption
            # plaintext; do not pretend it is ciphertext.
            action = "plaintext"
            plaintext_field = "input"
        score = min(100, _confidence(relation, event) + (2 if field == "output" else 0))
        item = {
            "field": field,
            "action": action,
            "plaintext_field": plaintext_field,
            "relation": relation,
            "offset": offset,
            "confidence": score,
            "event_bytes": event_bytes,
        }
        if best is None or item["confidence"] > best["confidence"]:
            best = item
    return best


def _event_payload(event: Dict[str, Any], field: str) -> Dict[str, Any]:
    raw = _event_bytes(event, field)
    if not raw:
        return {"ok": False, "error": "事件没有记录该方向字节"}
    return {
        "ok": True,
        "hex": raw.hex(),
        "base64": base64.b64encode(raw).decode("ascii"),
        "text": raw.decode("utf-8", "replace"),
        "preview": _preview_bytes(raw),
        "length": len(raw),
    }


def _event_key_args(event: Dict[str, Any]) -> Dict[str, str]:
    key_hex = str(event.get("key_hex") or "").strip()
    iv_hex = str(event.get("iv_hex") or "").strip()
    tag_hex = str(event.get("tag_hex") or "").strip()
    aad_hex = str(event.get("aad_hex") or "").strip()
    spec = _event_spec(event)
    return {
        "algorithm": spec["raw"] or spec["algorithm"],
        "mode": spec["mode"],
        "padding": spec["padding"],
        "key": "hex:" + key_hex if key_hex else "",
        "key_format": "hex" if key_hex else "auto",
        "iv": "hex:" + iv_hex if iv_hex else "",
        "iv_format": "hex" if iv_hex else "auto",
        "tag": tag_hex,
        "tag_format": "hex" if tag_hex else "auto",
        "aad": aad_hex,
    }


def _try_decrypt_event(event: Dict[str, Any], cipher_hex: str) -> Dict[str, Any]:
    args = _event_key_args(event)
    if not args["key"]:
        return {"ok": False, "error": "事件未捕获密钥，无法自动解密"}
    if not cipher_hex:
        return {"ok": False, "error": "没有密文字节"}
    spec = _event_spec(event)
    warnings: List[str] = []
    if not spec["mode"] and spec["algorithm"].upper() == "AES":
        warnings.append("事件未记录模式，按 AES/CBC 尝试")
    attempts: List[Tuple[str, str]] = [(cipher_hex, args["tag"])]
    # GCM tags are frequently appended to the ciphertext.  Try both the
    # explicit tag and the last 16 bytes before giving up.
    if spec["mode"].upper() == "GCM":
        if len(cipher_hex) > 32:
            attempts.append((cipher_hex[:-32], cipher_hex[-32:]))
        if args["tag"]:
            attempts.append((cipher_hex + args["tag"], ""))
    errors: List[str] = []
    for data_hex, tag in attempts:
        result = transform_payload(
            data_hex,
            action="decrypt",
            algorithm=args["algorithm"],
            mode=args["mode"],
            padding=args["padding"],
            key=args["key"],
            key_format=args["key_format"],
            iv=args["iv"],
            iv_format=args["iv_format"],
            input_format="hex",
            output_format="text",
            tag=tag,
            tag_format="hex" if tag else "auto",
            aad=args["aad"],
            max_output=MAX_BODY,
        )
        if result.get("ok"):
            result["warnings"] = list(dict.fromkeys([*warnings, *result.get("warnings", [])]))
            result["cipher_used"] = data_hex
            if tag:
                result["tag_used"] = tag
            return result
        errors.append(str(result.get("error") or "解密失败"))
    return {
        "ok": False,
        "error": "；".join(dict.fromkeys(errors)) or "解密失败",
        "warnings": warnings,
    }


def _plaintext_from_event(event: Dict[str, Any], field: str) -> Dict[str, Any]:
    payload = _event_payload(event, field)
    if not payload.get("ok"):
        return payload
    return {
        "ok": True,
        "from_event": True,
        "text": payload["text"],
        "hex": payload["hex"],
        "base64": payload["base64"],
        "preview": payload["preview"],
        "length": payload["length"],
    }


def _build_match(
    event: Dict[str, Any],
    event_index: int,
    candidate: Dict[str, Any],
    found: Dict[str, Any],
) -> Dict[str, Any]:
    offset = int(found.get("offset") or 0)
    cipher_bytes = candidate["bytes"][offset:]
    event_payload = found.get("event_bytes") or b""
    relation = str(found.get("relation") or "")
    if found.get("field") == "input" and relation == "embedded":
        cipher_bytes = candidate["bytes"][offset:]
    spec = _event_spec(event)
    match: Dict[str, Any] = {
        "event_index": event_index,
        "event": event,
        "op": str(event.get("op") or ""),
        "opmode": _event_opmode(event),
        "algorithm": spec["raw"] or spec["algorithm"],
        "algorithm_name": spec["algorithm"],
        "mode": spec["mode"],
        "padding": spec["padding"],
        "field": found.get("field"),
        "action": found.get("action"),
        "relation": relation,
        "offset": offset,
        "confidence": int(found.get("confidence") or 0),
        "path": candidate["path"],
        "encoding": candidate["encoding"],
        "body_length": candidate["length"],
        "key_hex": str(event.get("key_hex") or ""),
        "iv_hex": str(event.get("iv_hex") or ""),
        "tag_hex": str(event.get("tag_hex") or ""),
        "aad_hex": str(event.get("aad_hex") or ""),
        "cipher_hex": cipher_bytes.hex(),
        "event_cipher_hex": event_payload.hex() if found.get("field") == "output" else "",
        "reason": {
            "exact": "请求体字节与该事件字节完全一致",
            "prefix": "请求体以该事件字节开头或事件记录被截断",
            "embedded": "请求体包含该事件字节（可能带 IV/前缀）",
        }.get(relation, "字段内容与事件字节相符"),
    }
    if found.get("action") == "plaintext":
        match["decrypt"] = _plaintext_from_event(
            event, str(found.get("plaintext_field") or found.get("field") or "output")
        )
    else:
        match["decrypt"] = _try_decrypt_event(event, cipher_bytes.hex())
    return match


def match_event_to_body(
    body: Any,
    events: Sequence[Dict[str, Any]],
    content_type: str = "",
    target: str = "req",
) -> Dict[str, Any]:
    """Correlate one body with Frida crypto events and attempt decryption."""
    text = str(body or "")
    event_list = [
        event
        for event in (events or [])
        if isinstance(event, dict) and _is_relevant_event(event)
    ][:MAX_EVENTS]
    analysis = analyze_payload(text, content_type)
    candidates = _body_candidates(text, content_type)
    warnings: List[str] = []
    if not text.strip():
        warnings.append("目标 body 为空")
    if not event_list:
        warnings.append("没有 Frida crypto 事件；先加载 crypto_trace.js/native_crypto_trace.js 并触发加密请求")
    matches: List[Dict[str, Any]] = []
    for candidate in candidates:
        per_event: List[Tuple[int, Dict[str, Any]]] = []
        for index, event in enumerate(event_list):
            found = _event_best_match(event, candidate)
            if found:
                per_event.append((index, found))
        # Keep the strongest event for each field/path and avoid dozens of
        # duplicate matches when several Cipher.update events share bytes.
        per_event.sort(key=lambda item: -int(item[1].get("confidence") or 0))
        seen_signatures = set()
        for index, found in per_event:
            event = event_list[index]
            signature = (
                candidate["path"],
                str(event.get("op") or ""),
                str(event.get("opmode") or ""),
                str(event.get("key_hex") or ""),
                str(event.get("iv_hex") or ""),
                found.get("field"),
            )
            if signature in seen_signatures:
                continue
            seen_signatures.add(signature)
            match = _build_match(event, index, candidate, found)
            matches.append(match)
    matches.sort(key=lambda item: (-int(item.get("confidence") or 0), item.get("path", "")))
    matches = matches[:MAX_MATCHES]
    decrypted = sum(1 for item in matches if (item.get("decrypt") or {}).get("ok"))
    if matches and not decrypted:
        warnings.append("匹配到事件但没有可解密的密钥/IV，或算法参数不完整")
    if analysis.get("fields") and not matches:
        warnings.append("body 存在疑似加密字段，但没有事件字节与它对应；确认 Hook 已覆盖实际加密路径")
    summary = {
        "events": len(event_list),
        "candidates": len(candidates),
        "matches": len(matches),
        "decrypted": decrypted,
        "body_length": len(text),
    }
    return {
        "schema": SCHEMA,
        "ok": True,
        "target": target,
        "content_type": str(content_type or ""),
        "analysis": analysis,
        "matches": matches,
        "summary": summary,
        "warnings": warnings,
    }


def _record_content_type(record: Dict[str, Any], response: bool) -> str:
    headers = str(record.get("resp_headers" if response else "req_headers") or "")
    for line in headers.splitlines():
        if line.lower().startswith("content-type:"):
            return line.split(":", 1)[1].strip()
    return ""


def analyze_crypto_events(
    record: Dict[str, Any],
    events: Sequence[Dict[str, Any]],
    target: str = "req",
) -> Dict[str, Any]:
    """Correlate a captured proxy record with crypto events.

    ``target`` accepts ``req``/``resp`` and tolerates ``req_raw``/``resp_raw``;
    raw packet variants still use the body field because headers are not
    encrypted payload.
    """
    if not isinstance(record, dict):
        return {
            "schema": SCHEMA,
            "ok": False,
            "error": "record 必须是 dict",
            "matches": [],
            "summary": {"events": 0, "candidates": 0, "matches": 0, "decrypted": 0},
            "warnings": [],
        }
    response = str(target or "req").lower().startswith("resp")
    body = str(record.get("resp_body" if response else "req_body") or "")
    return match_event_to_body(
        body,
        events,
        content_type=_record_content_type(record, response),
        target="resp" if response else "req",
    )


def transform_with_event(
    event: Dict[str, Any],
    data: Any,
    action: str = "decrypt",
    input_format: str = "",
    output_format: str = "",
    max_output: int = MAX_BODY,
) -> Dict[str, Any]:
    """Use the key/IV/algorithm captured in one crypto event."""
    if not isinstance(event, dict):
        return {"ok": False, "error": "event 必须是 dict"}
    args = _event_key_args(event)
    if not args["key"]:
        return {"ok": False, "error": "事件未捕获密钥"}
    spec = _event_spec(event)
    return transform_payload(
        str(data or ""),
        action=str(action or "decrypt"),
        algorithm=args["algorithm"],
        mode=args["mode"],
        padding=args["padding"],
        key=args["key"],
        key_format=args["key_format"],
        iv=args["iv"],
        iv_format=args["iv_format"],
        input_format=input_format,
        output_format=output_format,
        tag=args["tag"],
        tag_format=args["tag_format"],
        aad=args["aad"],
        max_output=max_output,
    )


def _json_replace(body: str, path: str, value: str) -> Tuple[Optional[str], str]:
    try:
        parsed = json.loads(body)
    except ValueError:
        return None, "请求体不是合法 JSON"
    parts = _JSON_PATH_RE.findall(path[1:] if path.startswith("$") else path)
    if not parts:
        return None, "JSON 路径为空"
    node: Any = parsed
    parents: List[Tuple[Any, Any]] = []
    keys: List[Any] = []
    for name, index in parts:
        key: Any = int(index) if index else name
        keys.append(key)
        parents.append((node, key))
        try:
            node = node[key]
        except (KeyError, IndexError, TypeError):
            return None, f"JSON 路径不存在: {path}"
    if not parents:
        return None, "JSON 路径为空"
    parent, key = parents[-1]
    try:
        parent[key] = value
    except (KeyError, IndexError, TypeError):
        return None, f"JSON 路径不可写: {path}"
    return json.dumps(parsed, ensure_ascii=False, separators=(",", ":")), ""


def _form_replace(body: str, path: str, value: str) -> Tuple[Optional[str], str]:
    key = path[2:] if path.startswith("$.") else path
    pairs = parse_qsl(body, keep_blank_values=True)
    found = False
    updated: List[Tuple[str, str]] = []
    for name, old in pairs:
        if name == key:
            updated.append((name, value))
            found = True
        else:
            updated.append((name, old))
    if not found:
        return None, f"表单字段不存在: {key}"
    return urlencode(updated, doseq=True), ""


def replace_body_value(body: str, path: str, value: str) -> Dict[str, Any]:
    """Replace one JSON/form scalar or return the raw value at ``$``."""
    text = str(body or "")
    path = str(path or "$")
    if path == "$":
        return {"ok": True, "body": str(value), "path": path}
    if text.strip().startswith(("{", "[")):
        updated, error = _json_replace(text, path, value)
    else:
        updated, error = _form_replace(text, path, value)
    if updated is None:
        return {"ok": False, "error": error, "path": path, "body": text}
    return {"ok": True, "body": updated, "path": path}


def reencrypt_body(
    match: Dict[str, Any],
    plaintext: Any,
    body: str = "",
    output_format: str = "",
    append_tag: bool = False,
) -> Dict[str, Any]:
    """Re-encrypt a modified plaintext and replace the matched body field."""
    if not isinstance(match, dict):
        return {"ok": False, "error": "match 必须是 dict"}
    event = match.get("event")
    if not isinstance(event, dict):
        return {"ok": False, "error": "match 缺少 event"}
    encoding = str(match.get("encoding") or "").lower()
    if not output_format:
        output_format = "hex" if encoding == "hex" else "base64"
    result = transform_with_event(
        event,
        plaintext,
        action="encrypt",
        input_format="text",
        output_format=output_format,
    )
    if not result.get("ok"):
        return result
    ciphertext = str(result.get("output") or "")
    tag = str(result.get("tag") or "")
    appended = ""
    if append_tag and tag:
        try:
            tag_bytes = bytes.fromhex(tag)
            if output_format == "hex":
                appended = tag_bytes.hex()
            else:
                appended = base64.b64encode(tag_bytes).decode("ascii")
        except ValueError:
            appended = tag
    replacement = ciphertext + appended
    path = str(match.get("path") or "$")
    if not body:
        if path != "$":
            return {"ok": False, "error": "结构化 body 缺失，无法写回字段", "ciphertext": replacement}
        return {
            "ok": True,
            "body": replacement,
            "ciphertext": replacement,
            "tag": tag,
            "output_format": output_format,
        }
    replaced = replace_body_value(body, path, replacement)
    if not replaced.get("ok"):
        return {
            "ok": False,
            "error": replaced.get("error", "写回 body 失败"),
            "ciphertext": replacement,
            "tag": tag,
        }
    return {
        "ok": True,
        "body": replaced["body"],
        "ciphertext": replacement,
        "tag": tag,
        "output_format": output_format,
        "path": path,
    }


def format_matches(result: Dict[str, Any]) -> str:
    """Compact human-readable summary used by CLI/UI diagnostics."""
    lines: List[str] = []
    summary = result.get("summary") or {}
    lines.append(
        f"事件 {summary.get('events', 0)} · 候选 {summary.get('candidates', 0)} · "
        f"匹配 {summary.get('matches', 0)} · 解密 {summary.get('decrypted', 0)}"
    )
    for index, match in enumerate(result.get("matches") or [], 1):
        lines.append(
            f"{index}. {match.get('path')} [{match.get('encoding')}] "
            f"{match.get('algorithm')}/{match.get('mode') or '-'} "
            f"conf={match.get('confidence')} {match.get('reason')}"
        )
        decrypted = match.get("decrypt") or {}
        if decrypted.get("ok"):
            lines.append("   明文: " + str(decrypted.get("preview") or decrypted.get("text") or "")[:300])
        else:
            lines.append("   解密失败: " + str(decrypted.get("error") or "")[:300])
    for warning in result.get("warnings") or []:
        lines.append("提示: " + str(warning))
    return "\n".join(lines)
