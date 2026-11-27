import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import apk_analysis as a

RULES = a.compile_rules()


def hits(text):
    return {finding.rule for finding in a.scan_text(text, "t", RULES)}


def test_basic_auth_header_detected_in_header_and_code_forms():
    assert "Basic 认证头" in hits("Authorization: Basic dXNlcjpwYXNzd29yZA==")
    assert "Basic 认证头" in hits('addHeader("Authorization", "Basic dXNlcjpwYXNzd29yZA==")')
    assert "Basic 认证头" not in hits("Basic information about the account")


def test_mailgun_and_mapbox_tokens_detected():
    assert "Mailgun Key" in hits("key-0123456789abcdef0123456789abcdef")
    assert "Mapbox Token" in hits("pk.eyJ1IjoiZm9vIiwiYSI6ImNrMTIzNDU2Nzg5MCJ9.AbCdEfGhIjKlMnOpQrStUv")


def test_smali_and_url_fragment_key_value_strings_detected():
    assert "字符串内键值凭据" in hits('const-string v0, "password=hunter2hunter2"')
    assert "字符串内键值凭据" not in hits('const-string v0, "password="')


def test_properties_and_yaml_credentials_detected():
    assert "属性文件凭据" in hits("db.password=Zx81kqPw93")
    assert "属性文件凭据" in hits("client_secret: q8Hs72LmN0pRt")
    assert "属性文件凭据" not in hits("password = getPassword();")
    assert "属性文件凭据" not in hits("password = userPassword")
    assert "属性文件凭据" not in hits("token: ${API_TOKEN}")
    assert "属性文件凭据" not in hits("String password = input;")


def test_version_strings_are_not_reported_as_public_ips():
    for text in (
        'String v = "4.12.3.1";',
        'versionName = "2.0.1.5"',
        'SDK_VERSION="1.2.3.4"',
        "OID 1.2.840.113549.1.1.11",
        "build 5.6.7.8.9",
    ):
        assert "IPv4" not in hits(text), text


def test_real_public_ips_are_still_reported():
    assert "IPv4" in hits('String host = "47.98.12.34";')
    assert "IPv4" in hits("http://8.134.22.5:8080/api")
