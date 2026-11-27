import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import apk_analysis as a

RULES = a.compile_rules()


def hits(text):
    return {finding.rule for finding in a.scan_text(text, "t", RULES)}


def test_json_credential_fields_are_detected():
    assert "JSON 凭据字段" in hits('{"password": "Sup3rS3cret!"}')
    assert "JSON 凭据字段" in hits('{"clientSecret": "abcd1234efgh5678"}')


def test_json_placeholders_and_header_names_are_ignored():
    assert "JSON 凭据字段" not in hits('{"password": "changeme"}')
    assert "JSON 凭据字段" not in hits('{"token_type": "Bearer"}')
    assert "JSON 凭据字段" not in hits('{"password": "${DB_PASSWORD}"}')


def test_camel_case_secret_assignment_is_detected():
    assert "驼峰命名密钥" in hits('String secretKey = "abcd1234efgh5678";')
    assert "驼峰命名密钥" not in hits('String secretKey = "your_secret_here";')


def test_strings_xml_credentials_are_detected():
    assert "XML 凭据资源" in hits('<string name="google_api_key">AbCdEf123456GhIj</string>')
    assert "XML 凭据资源" not in hits('<string name="api_key">@string/other_key_ref</string>')


def test_http_url_embedded_credentials_are_detected():
    assert "HTTP URL 内嵌凭据" in hits('url = "http://admin:Passw0rd1@api.target.io/x"')
    assert "HTTP URL 内嵌凭据" not in hits('url = "https://api.target.io:8443/path?a=b@c"')


def test_additional_key_formats_are_detected():
    assert "加密/PGP 私钥" in hits("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert "加密/PGP 私钥" in hits("-----BEGIN PGP PRIVATE KEY BLOCK-----")
    assert "Telegram Bot Token" in hits("bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw")
    assert "微信 AppSecret" in hits("wxAppSecret=0123456789abcdef0123456789abcdef")
    azure = "AccountKey=" + "A" * 86 + "=="
    assert "Azure 存储密钥" in hits(azure)


def test_idcard_requires_valid_check_digit():
    assert "身份证号" in hits("id=11010519491231002X")
    assert "身份证号" not in hits("id=123456199001011234")


def test_header_name_constant_is_not_reported_as_password():
    assert "硬编码密码/密钥" not in hits('String TOKEN = "Authorization";')
    assert "硬编码密码/密钥" in hits('String password = "Sup3rS3cret!";')
