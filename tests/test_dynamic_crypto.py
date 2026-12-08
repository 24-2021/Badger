import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.crypto_tools import transform_payload  # noqa: E402
from src.dynamic_crypto import (  # noqa: E402
    analyze_crypto_events,
    match_event_to_body,
    reencrypt_body,
    replace_body_value,
    transform_with_event,
)

KEY = "31323334353637383930313233343536"
IV = "6162636465666768696a6b6c6d6e6f70"


def _encrypt_cbc(plaintext: str, output_format: str = "base64"):
    result = transform_payload(
        plaintext,
        "encrypt",
        "AES",
        "CBC",
        "pkcs7",
        key=KEY,
        key_format="hex",
        iv=IV,
        iv_format="hex",
        input_format="text",
        output_format=output_format,
    )
    assert result["ok"] is True, result
    return result


def _cbc_event(cipher_hex: str, plaintext_hex: str = "") -> dict:
    return {
        "op": "Cipher.doFinal",
        "opmode": "ENCRYPT",
        "algorithm": "AES/CBC/PKCS5Padding",
        "mode": "CBC",
        "padding": "PKCS5Padding",
        "key_hex": KEY,
        "iv_hex": IV,
        "input_hex": plaintext_hex,
        "output_hex": cipher_hex,
    }


def test_aes_cbc_json_correlation_decrypt_and_reencrypt():
    plaintext = '{"amount":1,"note":"pay"}'
    encrypted = _encrypt_cbc(plaintext)
    body = json.dumps({"data": encrypted["output"], "sign": "a" * 64})
    event = _cbc_event(encrypted["hex"], plaintext.encode().hex())
    result = match_event_to_body(body, [event], content_type="application/json")

    assert result["ok"] is True
    assert result["summary"]["matches"] == 1
    assert result["summary"]["decrypted"] == 1
    match = result["matches"][0]
    assert match["path"] == "$.data"
    assert match["encoding"] == "base64"
    assert match["confidence"] >= 95
    assert match["decrypt"]["ok"] is True
    assert plaintext in match["decrypt"]["text"]

    changed = '{"amount":2,"note":"changed"}'
    rebuilt = reencrypt_body(match, changed, body)
    assert rebuilt["ok"] is True, rebuilt
    rebuilt_json = json.loads(rebuilt["body"])
    assert rebuilt_json["sign"] == "a" * 64
    decrypted = transform_with_event(
        event,
        rebuilt_json["data"],
        action="decrypt",
        input_format="base64",
        output_format="text",
    )
    assert decrypted["ok"] is True, decrypted
    assert decrypted["output"] == changed


def test_form_hex_value_and_replace_body_value():
    plaintext = "hello=form&world"
    encrypted = _encrypt_cbc(plaintext, output_format="hex")
    body = "data=" + encrypted["output"] + "&version=2"
    event = _cbc_event(encrypted["hex"])
    result = match_event_to_body(
        body, [event], content_type="application/x-www-form-urlencoded"
    )
    assert result["matches"]
    match = result["matches"][0]
    assert match["path"] == "$.data"
    assert match["cipher_hex"] == encrypted["output"]
    assert "hello=form" in match["decrypt"]["text"]

    replaced = replace_body_value(body, "$.data", "deadbeef")
    assert replaced["ok"] is True
    assert "data=deadbeef" in replaced["body"]
    assert "version=2" in replaced["body"]


def test_prefix_match_handles_truncated_event_output():
    plaintext = "a" * 32
    encrypted = _encrypt_cbc(plaintext)
    cipher_hex = encrypted["hex"]
    event = _cbc_event(cipher_hex[:32], plaintext.encode().hex())
    body = json.dumps({"payload": encrypted["output"]})
    result = match_event_to_body(body, [event])
    assert result["matches"]
    match = result["matches"][0]
    assert match["relation"] == "prefix"
    # The body carries the complete ciphertext even though the event was
    # clipped by the hook's byte cap.
    assert match["cipher_hex"] == cipher_hex
    assert match["decrypt"]["ok"] is True
    assert match["decrypt"]["text"] == plaintext


def test_encrypt_event_input_is_plaintext_not_ciphertext():
    plaintext = "plain input value"
    encrypted = _encrypt_cbc(plaintext)
    event = _cbc_event(encrypted["hex"], plaintext.encode().hex())
    body = json.dumps({"raw": plaintext})
    result = match_event_to_body(body, [event])
    assert result["matches"]
    match = result["matches"][0]
    assert match["field"] == "input"
    assert match["action"] == "plaintext"
    assert match["decrypt"]["from_event"] is True
    assert match["decrypt"]["text"] == plaintext


def test_decrypt_event_returns_recorded_plaintext_without_key():
    plaintext = "server response"
    encrypted = _encrypt_cbc(plaintext)
    event = {
        "op": "Cipher.doFinal",
        "opmode": "DECRYPT",
        "algorithm": "AES/CBC/PKCS5Padding",
        "input_hex": encrypted["hex"],
        "output_hex": plaintext.encode().hex(),
    }
    body = json.dumps({"data": encrypted["output"]})
    result = match_event_to_body(body, [event])
    assert result["matches"]
    match = result["matches"][0]
    assert match["action"] == "plaintext"
    assert match["decrypt"]["ok"] is True
    assert match["decrypt"]["text"] == plaintext


def test_gcm_tag_appended_and_explicit_tag():
    plaintext = "gcm payload"
    encrypted = transform_payload(
        plaintext,
        "encrypt",
        "AES",
        "GCM",
        "none",
        key="00" * 16,
        key_format="hex",
        iv="00" * 12,
        iv_format="hex",
        input_format="text",
        output_format="hex",
    )
    assert encrypted["ok"] is True, encrypted
    tag = encrypted["tag"]
    event = {
        "op": "Cipher.doFinal",
        "opmode": "ENCRYPT",
        "algorithm": "AES/GCM/NoPadding",
        "mode": "GCM",
        "padding": "none",
        "key_hex": "00" * 16,
        "iv_hex": "00" * 12,
        "tag_hex": tag,
        "output_hex": encrypted["hex"] + tag,
    }
    body = json.dumps({"data": encrypted["hex"] + tag})
    result = match_event_to_body(body, [event])
    assert result["matches"], result
    match = result["matches"][0]
    assert match["decrypt"]["ok"] is True, match["decrypt"]
    assert match["decrypt"]["text"] == plaintext

    body_without_tag = json.dumps({"data": encrypted["hex"]})
    result = match_event_to_body(body_without_tag, [event])
    # Event output includes the tag, while the body only has ciphertext, so
    # this is an embedded/prefix match at best; decryption still uses the
    # explicit event tag.
    assert result["matches"]
    assert result["matches"][0]["decrypt"]["ok"] is True


def test_malformed_and_irrelevante_events_are_ignored():
    body = json.dumps({"data": "QUJDREVGR0hJSktMTU5PUA=="})
    events = [
        None,
        {},
        {"op": "SecretKeySpec", "key_hex": "00" * 16},
        {"op": "Cipher.doFinal", "output_hex": "zz", "key_hex": "00"},
    ]
    result = match_event_to_body(body, events)
    assert result["ok"] is True
    assert result["summary"]["events"] == 2
    assert result["matches"] == []
    assert result["warnings"]


def test_analyze_crypto_events_selects_request_or_response():
    plaintext = "request secret"
    encrypted = _encrypt_cbc(plaintext)
    event = _cbc_event(encrypted["hex"])
    record = {
        "req_headers": "Content-Type: application/json",
        "req_body": json.dumps({"data": encrypted["output"]}),
        "resp_headers": "Content-Type: text/plain",
        "resp_body": "not encrypted",
    }
    request = analyze_crypto_events(record, [event], target="req")
    assert request["target"] == "req"
    assert request["matches"][0]["decrypt"]["text"] == plaintext
    response = analyze_crypto_events(record, [event], target="resp")
    assert response["target"] == "resp"
    assert response["matches"] == []
