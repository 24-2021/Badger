import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import apk_analysis as a

RULES = a.compile_rules()


def hits(text):
    return {finding.rule for finding in a.scan_text(text, "t", RULES)}


def test_xml_ui_strings_and_svg_paths_are_not_credentials():
    for text in (
        '<string name="password_toggle_content_description">Toggle password visibility</string>',
        '<string name="path_password_eye_mask_strike_through">M2,4.27 L19.73,22 L21,20.73</string>',
        '<string name="password_hint">请输入您的登录密码</string>',
    ):
        assert "XML 凭据资源" not in hits(text), text


def test_xml_real_key_value_is_still_reported():
    assert "XML 凭据资源" in hits('<string name="google_api_key">AbCdEf123456GhIj</string>')


def test_java_expression_is_not_a_hardcoded_token():
    line = 'x = cond ? "token: ".concat(v4) : new String("abc");'
    assert "硬编码密码/密钥" not in hits(line)
    assert "硬编码密码/密钥" in hits('String token = "a1b2c3d4e5f6";')


def _finding(rule, match, file):
    return a.Finding(rule=rule, severity="low", match=match, file=file, line=1, context="")


def test_email_and_wechat_appid_repeat_across_files_dedupe_to_one_identity():
    for rule, value in (("邮箱地址", "dev@corp-mail.com"), ("微信 AppID", "wx0123456789abcdef")):
        first = a._dedupe_value(_finding(rule, value, "values/strings.xml"))
        second = a._dedupe_value(_finding(rule, value, "values-zh/strings.xml"))
        assert first and first == second
    other = a._dedupe_value(_finding("邮箱地址", "ops@corp-mail.com", "values/strings.xml"))
    assert other != a._dedupe_value(_finding("邮箱地址", "dev@corp-mail.com", "values/strings.xml"))


def test_dex_string_pool_run_is_not_a_hardcoded_password():
    glued = 'password=" ..android:savedDialogState ..android:showsDialog ..android:style"'
    assert "硬编码密码/密钥" not in hits(glued)
    assert "硬编码密码/密钥" in hits('String password="Tr0ub4dor&3xyz";')
