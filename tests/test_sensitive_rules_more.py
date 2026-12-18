import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src import apk_analysis as a

RULES = a.compile_rules()


def hits(text):
    return {finding.rule for finding in a.scan_text(text, "t", RULES)}


def luhn_complete(prefix):
    total = 0
    for index, char in enumerate(reversed(prefix + "0")):
        number = int(char)
        if index % 2 == 1:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    for digit in range(10):
        candidate = prefix + str(digit)
        s = 0
        for i, ch in enumerate(reversed(candidate)):
            n = int(ch)
            if i % 2 == 1:
                n *= 2
                if n > 9:
                    n -= 9
            s += n
        if s % 10 == 0:
            return candidate
    raise AssertionError("no check digit")


def test_tencent_map_key_pattern_and_placeholders():
    real = "6GQBZ-ILD3R-4E4W2-WKRMT-C6W32-NGFTK"
    assert "腾讯地图 Key" in hits('android:value="%s"' % real)
    assert "腾讯地图 Key" not in hits('android:value="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"')
    assert "腾讯地图 Key" not in hits('android:value="ABCDE-ABCDE-ABCDE-ABCDE-ABCDE-ABCDE"')
    assert "腾讯地图 Key" not in hits('android:value="00000-11111-22222-33333-44444-55555"')
    assert "腾讯地图 Key" not in hits('android:value="AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-GGGGG"')
    assert "腾讯地图 Key" not in hits('android:value="6gqbz-ild3r-4e4w2-wkrmt-c6w32-ngftk"')


def test_cloud_service_tokens():
    cases = {
        "DigitalOcean Token": "dop_v1_" + "a1b2c3d4" * 8,
        "HashiCorp Vault Token": "hvs." + "A1b2C3d4" * 4,
        "Google OAuth Client Secret": "GOCSPX-" + "aB3dE5fG" * 3,
        "HuggingFace Token": "hf_" + "aB3dE5fG" * 4,
        "Sentry Auth Token": "sntrys_" + "aB3dE5fG" * 6,
    }
    for rule, token in cases.items():
        assert rule in hits('token = "%s";' % token), rule
    # Minimum-length bodies ending in allowed punctuation must not be lost to a trailing \b.
    assert "HashiCorp Vault Token" in hits('token = "hvs.%s";' % ("A1b2C3d4" * 2 + "A1b2C3d-"))
    assert "Google OAuth Client Secret" in hits('token = "GOCSPX-%s";' % ("aB3dE5fG" * 2 + "aB3-"))
    assert "Sentry Auth Token" in hits('token = "sntrys_%s";' % ("aB3dE5fG" * 4 + "aB3dE5=="))
    assert "HashiCorp Vault Token" not in hits('token = "hvs.%s";' % ("A1b2C3d4" * 2 + "A1b2C3d"))


def test_expanded_bank_card_networks():
    cards = {
        "amex": luhn_complete("34" + "123456789012"),
        "jcb": luhn_complete("3530" + "123456789012"),
        "discover": luhn_complete("6011" + "123456789012"),
        "visa13": luhn_complete("412345678901"),
        "visa19": luhn_complete("412345678901234567"),
        "mastercard2": luhn_complete("2221" + "12345678901"),
    }
    for label, card in cards.items():
        assert "银行卡号" in hits('card = "%s";' % card), (label, card)
        broken = card[:-1] + str((int(card[-1]) + 1) % 10)
        assert "银行卡号" not in hits('card = "%s";' % broken), (label, broken)
    for label, card in {
        "mc2720": luhn_complete("2720" + "12345678901"),
        "jcb3528": luhn_complete("3528" + "12345678901"),
        "jcb3589": luhn_complete("3589" + "12345678901"),
        "discover644": luhn_complete("644" + "123456789012"),
        "discover649": luhn_complete("649" + "123456789012"),
    }.items():
        assert "银行卡号" in hits('card = "%s";' % card), (label, card)
    for label, card in {
        "mc2220": luhn_complete("2220" + "12345678901"),
        "mc2721": luhn_complete("2721" + "12345678901"),
        "jcb3527": luhn_complete("3527" + "12345678901"),
        "jcb3590": luhn_complete("3590" + "12345678901"),
        "discover643": luhn_complete("643" + "123456789012"),
    }.items():
        assert "银行卡号" not in hits('card = "%s";' % card), (label, card)


def test_passport_old_and_new_formats():
    assert "护照号" in hits('passport = "E12345678"')
    assert "护照号" in hits('护照号: EA1234567')
    assert "护照号" in hits('passport = "G12345678"')
    assert "护照号" not in hits('passport = "EA12345"')
    assert "护照号" not in hits('passport = "EA12345678"')
