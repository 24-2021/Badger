import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import apk_analysis as a

RULES = a.compile_rules()


def hits(text):
    return {finding.rule for finding in a.scan_text(text, "t", RULES)}


def test_java_numeric_literals_are_not_phone_numbers():
    for text in (
        "downloadInfo.flag = 17179869184L | j;",
        "long mask = 0x13912345678L;",
        "long id = 113912345678;",
        'String s = "a13912345678b";',
    ):
        assert "中国手机号" not in hits(text), text


def test_phone_numbers_next_to_chinese_text_and_country_code_still_match():
    assert "中国手机号" in hits("手机号13912345678请联系")
    assert "中国手机号" in hits('phone = "+8613912345678"')
    assert "中国手机号" in hits('phone = "13912345678"')


def test_public_app_ids_are_not_reported_as_sdk_secrets():
    assert "SDK 凭据字段" not in hits('public static final String QQ_APPID = "100686848";')
    assert "SDK 凭据字段" in hits('String jpush_appkey = "abcd1234efgh5678ijkl";')
