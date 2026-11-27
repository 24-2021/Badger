import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import apk_analysis as a

RULES = a.compile_rules()
GENERIC = {"硬编码密码/密钥", "签名密钥", "驼峰命名密钥"}


def generic_hits(text):
    return {f.rule for f in a.scan_text(text, "t", RULES)} & GENERIC


def test_constant_names_with_field_name_values_are_not_secrets():
    for text in (
        'public static final String RECEIVE_TOKEN = "down_msg_receive_token";',
        'public static final String KEY_ACCESSTOKEN = "accessToken";',
        'public static final String ACTIVITY_ENCRY_TOKEN = "com.tencent.open.agent.EncryTokenActivity";',
        'public static final String TOKEN = "_message_token";',
        'private static final String OPPO_INTERFACE_TOKEN = "com.heytap.openid.IOpenID";',
    ):
        assert not generic_hits(text), text


def test_log_concat_and_regex_literals_are_not_secrets():
    assert not generic_hits('a2 = hi.a("fetchPhotonData krViewToken: ", krViewToken, ", key:", key, ", value:");')
    assert not generic_hits('private static final String TOKEN = "([a-zA-Z0-9-!#$%&\'*+.^_`{|}~]+)";')


def test_credentials_with_digits_or_long_caps_keys_are_still_reported():
    assert "硬编码密码/密钥" in generic_hits('public static final String ATTA_TOKEN = "3978713261";')
    assert "签名密钥" in generic_hits('this.SIGN_KEY = "a73c909f";')
    assert generic_hits('String apiSecret = "HPUAABCDEFGHIJKLMNOP";')
    assert "硬编码密码/密钥" in generic_hits('String password = "Sup3rS3cret!";')


def test_carrier_wap_gateways_are_not_reported_as_internal_hosts():
    hits = {f.rule for f in a.scan_text('b = "10.0.0.172"; c = "10.0.0.200";', "t", RULES)}
    assert "内网地址" not in hits
    hits = {f.rule for f in a.scan_text('String h = "10.2.0.1";', "t", RULES)}
    assert "内网地址" in hits


def test_hyphenated_passphrase_without_digits_is_still_reported():
    assert "硬编码密码/密钥" in generic_hits('String password = "super-secret-value";')


def test_string_concatenation_in_log_message_is_not_a_secret():
    line = 'sb.append("\\n token: " + req.token + "\\n  name: " + req.name);'
    assert not generic_hits(line)
