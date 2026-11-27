import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.crypto_tools import (  # noqa: E402
    analyze_payload,
    decode_layers,
    format_analysis,
    parse_cipher_spec,
    transform_payload,
)


def test_aes_nist_ecb_vector():
    result = transform_payload(
        "00112233445566778899aabbccddeeff",
        "encrypt",
        "AES",
        "ECB",
        "none",
        key="000102030405060708090a0b0c0d0e0f",
        key_format="hex",
        input_format="hex",
        output_format="hex",
    )
    assert result["ok"] is True, result
    assert result["output"] == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert result["padding_used"] == "none"
    assert result["binary"] is True
    assert result["text"] == ""


def test_aes_nist_cbc_vector_and_roundtrip():
    encrypted = transform_payload(
        "6bc1bee22e409f96e93d7e117393172a",
        "encrypt",
        "AES",
        "CBC",
        "none",
        key="2b7e151628aed2a6abf7158809cf4f3c",
        key_format="hex",
        iv="000102030405060708090a0b0c0d0e0f",
        iv_format="hex",
        input_format="hex",
        output_format="hex",
    )
    assert encrypted["ok"] is True, encrypted
    assert encrypted["output"] == "7649abac8119b246cee98e9b12e9197d"
    decrypted = transform_payload(
        encrypted["output"],
        "decrypt",
        "AES",
        "CBC",
        "none",
        key="2b7e151628aed2a6abf7158809cf4f3c",
        key_format="hex",
        iv="000102030405060708090a0b0c0d0e0f",
        iv_format="hex",
        input_format="hex",
        output_format="hex",
    )
    assert decrypted["ok"] is True, decrypted
    assert decrypted["output"] == "6bc1bee22e409f96e93d7e117393172a"


def test_aes_gcm_roundtrip_returns_nonce_and_tag():
    encrypted = transform_payload(
        "00" * 16,
        "encrypt",
        "AES",
        "GCM",
        "none",
        key="00" * 16,
        key_format="hex",
        iv="00" * 12,
        iv_format="hex",
        input_format="hex",
        output_format="hex",
    )
    assert encrypted["ok"] is True, encrypted
    assert encrypted["output"] == "0388dace60b6a392f328c2b971b2fe78"
    assert encrypted["tag"] == "ab6e47d42cec13bdf53a67b21257bddf"
    assert encrypted["iv"] == "00" * 12
    decrypted = transform_payload(
        encrypted["output"],
        "decrypt",
        "AES",
        "GCM",
        "none",
        key="00" * 16,
        key_format="hex",
        iv=encrypted["iv"],
        iv_format="hex",
        tag=encrypted["tag"],
        tag_format="hex",
        input_format="hex",
        output_format="hex",
    )
    assert decrypted["ok"] is True, decrypted
    assert decrypted["output"] == "00" * 16


def test_decode_layers_nested_base64():
    raw = json.dumps({"hello": "world"}).encode("utf-8")
    inner = base64.b64encode(raw).decode("ascii")
    outer = base64.b64encode(inner.encode("ascii")).decode("ascii")
    result = decode_layers(outer)
    assert [stage["encoding"] for stage in result["stages"]] == ["base64", "base64"]
    assert result["text"] == raw.decode("utf-8")


def test_jwt_and_json_field_analysis():
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(b'{"sub":"alice","role":"admin"}').decode().rstrip("=")
    token = f"{header}.{payload}.c2ln"
    result = analyze_payload(json.dumps({"token": token}))
    assert result["ok"] is True
    assert result["jwt"]["alg"] == "HS256"
    fields = {item["path"]: item for item in result["fields"]}
    assert fields["$.token"]["encoding"] == "jwt"
    assert fields["$.token"]["suspected"] is True
    assert "JWT" in format_analysis(result)


def test_analysis_flags_base64_ciphertext_not_plain_text():
    data = base64.b64encode(b"0123456789abcdef").decode()
    result = analyze_payload(json.dumps({"data": data}), "application/json")
    entry = next(item for item in result["fields"] if item["path"] == "$.data")
    assert entry["encoding"] == "base64"
    assert entry["decoded_length"] == 16
    assert entry["suspected"] is True
    plain = analyze_payload(json.dumps({"name": "alice", "city": "beijing"}))
    assert not any(item["suspected"] for item in plain["fields"])


def test_key_and_iv_auto_formats():
    key = "00112233445566778899aabbccddeeff"
    iv = "0102030405060708090a0b0c0d0e0f10"
    result = transform_payload(
        "hello",
        "encrypt",
        "AES",
        "CBC",
        "pkcs7",
        key=key,
        iv=iv,
        input_format="text",
        output_format="base64",
    )
    assert result["ok"] is True, result
    assert result["key_format"] == "hex"
    assert result["iv_format"] == "hex"
    assert result["binary"] is True


def test_parse_cipher_spec_android_spellings():
    assert parse_cipher_spec("AES/CBC/PKCS5Padding")["padding"] == "pkcs7"
    assert parse_cipher_spec("AES-128-GCM")["mode"] == "GCM"
    assert parse_cipher_spec("DESede/CBC/PKCS5Padding")["algorithm"] == "3DES"
    assert parse_cipher_spec("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")["padding"] == "oaep-sha256"


def test_rsa_oaep_roundtrip():
    from Crypto.PublicKey import RSA

    key = RSA.generate(1024)
    encrypted = transform_payload(
        "hello rsa",
        "encrypt",
        "RSA",
        "ECB",
        "oaep-sha256",
        key=key.publickey().export_key().decode("ascii"),
        key_format="pem",
        input_format="text",
        output_format="base64",
    )
    assert encrypted["ok"] is True, encrypted
    decrypted = transform_payload(
        encrypted["output"],
        "decrypt",
        "RSA",
        "ECB",
        "oaep-sha256",
        key=key.export_key().decode("ascii"),
        key_format="pem",
        input_format="base64",
        output_format="text",
    )
    assert decrypted["ok"] is True, decrypted
    assert decrypted["text"] == "hello rsa"


def test_wrong_padding_reports_error():
    result = transform_payload(
        "00112233445566778899aabbccddeeff",
        "decrypt",
        "AES",
        "CBC",
        "pkcs7",
        key="000102030405060708090a0b0c0d0e0f",
        key_format="hex",
        iv="000102030405060708090a0b0c0d0e0f",
        iv_format="hex",
        input_format="hex",
    )
    assert result["ok"] is False
    assert "填充" in result["error"] or "padding" in result["error"].lower()


def test_xor_and_decode_action():
    encrypted = transform_payload(
        "hello",
        "encrypt",
        "XOR",
        "",
        "none",
        key="key",
        key_format="utf8",
        input_format="text",
        output_format="hex",
    )
    assert encrypted["ok"] is True
    decrypted = transform_payload(
        encrypted["output"],
        "decrypt",
        "XOR",
        "",
        "none",
        key="key",
        key_format="utf8",
        input_format="hex",
        output_format="text",
    )
    assert decrypted["text"] == "hello"
    decoded = transform_payload(base64.b64encode(b"decoded").decode(), "decode")
    assert decoded["ok"] is True
    assert decoded["text"] == "decoded"
