import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import apk_analysis as a

RULES = a.compile_rules()


def hits(text):
    return {finding.rule for finding in a.scan_text(text, "t", RULES)}


def luhn_complete(prefix):
    total = 0
    for index, char in enumerate(reversed(prefix)):
        number = int(char)
        if index % 2 == 0:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return prefix + str((10 - total % 10) % 10)


def test_cloud_and_service_tokens_are_detected():
    cases = {
        "AWS 临时凭据 Key": "ASIA" + "A1B2C3D4E5F6G7H8",
        "火山引擎/金山云 AK": "AKLT" + "a1B2c3D4e5F6g7H8i9J0",
        "GitLab Token": "glpat-" + "A1b2C3d4E5f6G7h8I9j0",
        "npm Token": "npm_" + "a1B2" * 9,
        "OpenAI/Anthropic Key": "sk-" + "A1b2" * 10,
        "Slack Webhook": "https://hooks.slack.com/services/T" + "ABCDEFGH1" + "/B" + "ABCDEFGH1" + "/" + "a1B2c3D4e5F6g7H8i9J0",
        "Base64 PKCS8 私钥": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "A" * 120,
        "Sentry DSN": "https://" + "a1b2c3d4" * 4 + "@o4500.ingest.sentry.io/1234567",
    }
    for rule, text in cases.items():
        assert rule in hits('x = "%s";' % text), rule


def test_ordinary_text_does_not_trigger_cloud_rules():
    watched = {"OpenAI/Anthropic Key", "npm Token", "AWS 临时凭据 Key", "Sentry DSN"}
    for text in (
        'String s = "sk-learn is a library";',
        'Log.d("npm_install", "ok");',
        'x = "ASIA_PACIFIC_REGION_NAME";',
        'url = "https://sentry.io/organizations/acme/issues/";',
    ):
        assert not watched & hits(text), text


def test_cloud_ak_sk_field_assignments():
    assert "云厂商 AK/SK 字段" in hits('String huaweiAccessKey = "HPUAABCDEFGHIJKLMNOP";')
    assert "云厂商 AK/SK 字段" not in hits('String ossSecretKey = "secret_key_field_name";')


def test_sdk_and_app_credentials():
    assert "SDK 凭据字段" in hits('String jpush_appkey = "abcd1234efgh5678ijkl";')
    assert "AppSecret(32位hex)" in hits('String appSecret = "' + "a1b2c3d4" * 4 + '";')
    assert "支付宝 AppID" in hits('String alipay_app_id = "2021001234567890";')
    assert "微信 AppID" in hits('String id = "wx1234567890abcdef";')


def test_manifest_meta_data_secrets():
    key = "0123456789abcdef0123456789abcdef"
    positive = '<meta-data android:name="com.amap.api.v2.apikey" android:value="%s"/>' % key
    assert "Manifest meta-data 密钥" in hits(positive)
    reference = '<meta-data android:name="com.amap.api.v2.apikey" android:value="@string/amap_key"/>'
    assert "Manifest meta-data 密钥" not in hits(reference)
    unrelated = '<meta-data android:name="com.google.android.gms.version" android:value="12451000"/>'
    assert "Manifest meta-data 密钥" not in hits(unrelated)


def test_bank_card_requires_valid_luhn_checksum():
    card = luhn_complete("622202123456789")
    assert len(card) == 16
    assert "银行卡号" in hits('String card = "%s";' % card)
    broken = card[:-1] + str((int(card[-1]) + 1) % 10)
    assert "银行卡号" not in hits('String card = "%s";' % broken)


def test_phone_numbers_in_chinese_context_and_with_country_code():
    assert "中国手机号" in hits("手机号13912345678请联系")
    assert "中国手机号" in hits('phone = "+8613912345678"')
    assert "中国手机号" not in hits('long id = 113912345678;')


def test_id_card_in_chinese_context_still_needs_valid_check_digit():
    assert "身份证号" in hits("身份证11010519491231002X号")
    assert "身份证号" not in hits("身份证123456199001011234号")


def test_email_noise_is_filtered_but_real_addresses_are_reported():
    assert "邮箱地址" in hits('String mail = "zhangsan@corp-mail.com";')
    for text in (
        'String mail = "someone@example.com";',
        'String mail = "noreply@android.com";',
        'String mail = "user@domain.com";',
    ):
        assert "邮箱地址" not in hits(text), text


def test_device_identifiers():
    assert "IMEI" in hits('String imei = "356938035643809";')
    assert "MAC 地址" in hits('String mac = "a4:5e:60:c8:11:22";')
    assert "MAC 地址" not in hits('String mac = "00:00:00:00:00:00";')
    assert "MAC 地址" not in hits('String mac = "02:00:00:00:00:00";')
