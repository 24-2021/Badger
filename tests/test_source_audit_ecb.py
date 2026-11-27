import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.security_audit import audit_sources


def _audit(source):
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "com.example.app", "jadx", "sources", "com", "example")
        os.makedirs(path)
        with open(os.path.join(path, "C.java"), "w", encoding="utf-8") as handle:
            handle.write(source)
        return audit_sources("com.example.app", tmp)


def _ecb_hits(result):
    return [item for item in result["findings"] if item["title"] == "AES ECB 模式"]


def test_bare_algorithm_names_are_reported_as_default_ecb():
    for name in ("AES", "DES", "DESede", "Blowfish"):
        result = _audit('class C { void f() { Cipher.getInstance("%s"); } }' % name)
        assert len(_ecb_hits(result)) == 1, name


def test_explicit_ecb_still_reported():
    result = _audit('class C { void f() { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }')
    assert len(_ecb_hits(result)) == 1


def test_safe_modes_and_other_algorithms_are_not_flagged():
    source = (
        'class C { void f() {'
        ' Cipher.getInstance("AES/GCM/NoPadding");'
        ' Cipher.getInstance("AES/CBC/PKCS5Padding");'
        ' Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding".replace("x", "y"));'
        ' Cipher.getInstance("ChaCha20-Poly1305");'
        ' } }'
    )
    result = _audit(source)
    # Only the RSA/ECB string is an explicit ECB spelling; the rest must stay clean.
    assert len(_ecb_hits(result)) == 1
    assert "RSA/ECB" in _ecb_hits(result)[0]["evidence"]
