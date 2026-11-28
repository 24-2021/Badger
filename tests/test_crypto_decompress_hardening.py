import base64
import gzip
import os
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import crypto_tools


def test_decompress_roundtrip_gzip_and_zlib():
    payload = b'{"hello": "world"}' * 10
    assert crypto_tools._decompress(gzip.compress(payload)) == (payload, "gzip")
    assert crypto_tools._decompress(zlib.compress(payload)) == (payload, "zlib")


def test_decompress_refuses_zip_bomb(monkeypatch):
    monkeypatch.setattr(crypto_tools, "MAX_DECOMPRESSED", 1024 * 1024)
    bomb_gzip = gzip.compress(b"\x00" * (8 * 1024 * 1024))
    bomb_zlib = zlib.compress(b"\x00" * (8 * 1024 * 1024))
    assert len(bomb_gzip) < 64 * 1024
    assert crypto_tools._decompress(bomb_gzip) is None
    assert crypto_tools._decompress(bomb_zlib) is None


def test_decompress_truncated_or_corrupt_returns_none_instead_of_raising():
    data = gzip.compress(b"A" * 5000)
    assert crypto_tools._decompress(data[: len(data) // 2]) is None
    assert crypto_tools._decompress(zlib.compress(b"A" * 5000)[:10]) is None
    assert crypto_tools._decompress(b"\x1f\x8b" + b"garbage") is None


def test_decode_layers_survives_base64_wrapped_bomb(monkeypatch):
    monkeypatch.setattr(crypto_tools, "MAX_DECOMPRESSED", 1024 * 1024)
    encoded = base64.b64encode(gzip.compress(b"\x00" * (8 * 1024 * 1024))).decode("ascii")
    result = crypto_tools.decode_layers(encoded)
    assert isinstance(result, dict)


def test_decompress_keeps_all_concatenated_gzip_members():
    payload = b"first-member" + b"second-member"
    first = gzip.compress(b"first-member")
    second = gzip.compress(b"second-member")
    assert crypto_tools._decompress(first + second) == (payload, "gzip")


def test_decompress_caps_total_expansion_across_members(monkeypatch):
    monkeypatch.setattr(crypto_tools, "MAX_DECOMPRESSED", 1024)
    member = gzip.compress(b"A" * 800)
    assert crypto_tools._decompress(member) == (b"A" * 800, "gzip")
    assert crypto_tools._decompress(member + member) is None
