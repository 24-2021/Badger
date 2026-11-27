import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import security_audit as sa


def test_short_values_are_fully_masked():
    for value in ("abcdef", "12345678", "abc"):
        assert sa._redact(value) == "***"


def test_long_values_keep_only_edges():
    assert sa._redact("abcdefghijkl") == "ab***kl"


def test_redact_url_masks_keys_and_auth():
    url = "http://h/x?api_key=SECRETVALUE&authorization=abc123&name=bob"
    out = sa._redact_url(url)
    assert "SECRETVALUE" not in out and "abc123" not in out
    assert "name=bob" in out


def test_redact_evidence_masks_credentials():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijkl"
    cases = [
        "api_key=ABCDEF123456",
        "Authorization: Bearer abcdef1234567890",
        "Authorization: Basic dXNlcjpwYXNz",
        "cookie=SESSIONVALUE99",
        "found " + jwt,
        "id 11010519491231002X",
    ]
    secrets = ["ABCDEF123456", "abcdef1234567890", "dXNlcjpwYXNz", "SESSIONVALUE99", jwt, "11010519491231002X"]
    for text, secret in zip(cases, secrets):
        assert secret not in sa._redact_evidence(text), text


def test_redact_evidence_keeps_harmless_text():
    assert sa._redact_evidence("hello world") == "hello world"
