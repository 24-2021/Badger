import json
import os
import tempfile
import zipfile

from src.security_audit import (
    audit_apk,
    audit_device,
    audit_sources,
    audit_traffic,
    build_checklist,
    checklist,
    merge_coverage,
    run_security_report,
)


MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app" versionName="1.0" versionCode="1">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="29" />
  <application android:debuggable="true" android:allowBackup="false"
      android:usesCleartextTraffic="true" android:networkSecurityConfig="@xml/network_security_config">
    <activity android:name=".MainActivity" android:exported="true" />
    <activity android:name=".SafeActivity" android:exported="true" android:permission="com.example.PERM" />
    <service android:name=".SyncService" android:exported="true" />
    <receiver android:name=".BootReceiver" android:exported="true" />
    <provider android:name=".DataProvider" android:exported="true"
        android:authorities="com.example.provider" />
  </application>
</manifest>
"""

NETWORK_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true" />
  <domain-config cleartextTrafficPermitted="true">
    <domain includeSubdomains="true">api.example.com</domain>
  </domain-config>
</network-security-config>
"""


def _make_apk(path):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", MANIFEST)
        zf.writestr("res/xml/network_security_config.xml", NETWORK_CONFIG)
        zf.writestr("META-INF/CERT.RSA", b"fake signature")
        zf.writestr("assets/client.pem", b"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n")


def test_checklist_starts_untested():
    result = checklist()
    assert result["total"] == 41
    assert all(item["status"] == "not_tested" for item in result["items"])
    assert result["statuses"]["fail"] == 0


def test_build_checklist_merges_coverage():
    merged = merge_coverage(
        {"coverage": {"2.7.1": {"status": "fail", "evidence": ["debuggable=true"], "source": ["apk"]}}},
        {"coverage": {"2.7.1": {"status": "pass", "evidence": ["ignored"], "source": ["source"]}}},
    )
    result = build_checklist(merged)
    item = next(item for item in result["items"] if item["id"] == "2.7.1")
    assert item["status"] == "fail"
    assert item["evidence"] == ["debuggable=true"]
    assert result["statuses"]["fail"] == 1


def test_apk_audit_manifest_components_and_signature():
    with tempfile.TemporaryDirectory() as tmp:
        apk = os.path.join(tmp, "base.apk")
        _make_apk(apk)
        result = audit_apk([apk])
    assert result["ok"] is True
    assert result["package"] == "com.example.app"
    assert result["manifest"]["application"]["debuggable"] is True
    assert result["manifest"]["application"]["allow_backup"] is False
    assert result["manifest"]["application"]["uses_cleartext_traffic"] is True
    assert result["signature"]["v1"] is True
    assert result["signature"]["v2"] is False
    checks = {item["check"] for item in result["findings"]}
    assert {"2.7.1", "2.5.3", "2.5.5", "2.7.6", "2.8.1", "2.8.2", "2.8.3", "2.8.4"} <= checks
    assert result["coverage"]["2.8.1"]["status"] == "fail"
    assert result["coverage"]["2.8.2"]["status"] == "fail"
    assert result["coverage"]["2.7.2"]["status"] == "pass"
    assert result["network_security_configs"][0]["cleartext_allowed"] is True
    assert result["network_security_configs"][0]["domains"][0]["domains"] == ["api.example.com"]
    assert result["certificates"]["private_key_files"] == ["assets/client.pem"]
    assert len(result["findings"]) < 30
    assert any("3 个" in str(item["evidence"]) or "1 个" in str(item["evidence"]) for item in result["findings"])


def test_source_audit_rules():
    source = r'''
package com.example.app;
class Crypto {
  void run() {
    String key = new SecretKeySpec("1234567890123456".getBytes(), "AES");
    Cipher.getInstance("AES/ECB/PKCS5Padding");
    Cipher.getInstance("DES/CBC/PKCS5Padding");
    TrustManager[] tm = new TrustManager[] { new X509TrustManager() {} };
    client.setHostnameVerifier(new HostnameVerifier() { public boolean verify(String h, SSLSession s) { return true; } });
    webView.addJavascriptInterface(this, "bridge");
    String url = "http://api.target.io/login";
    Log.d("auth", "password=" + password);
    db.rawQuery("select * from user where name='" + name + "'", null);
    registerReceiver(receiver, filter);
  }
}
'''
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "com.example.app", "jadx", "sources", "com", "example", "app")
        os.makedirs(path)
        with open(os.path.join(path, "Crypto.java"), "w", encoding="utf-8") as handle:
            handle.write(source)
        result = audit_sources("com.example.app", tmp)
    assert result["ok"] is True
    assert result["scanned_files"] == 1
    by_check = {}
    for item in result["findings"]:
        by_check.setdefault(item["check"], []).append(item)
    for check in ("2.3.1", "2.3.2", "2.5.1", "2.5.2", "2.5.4", "2.5.3", "2.9.3", "2.4.2", "2.4.5"):
        assert check in by_check, check
    assert result["coverage"]["2.5.1"]["status"] == "fail"
    assert result["coverage"]["2.9.3"]["status"] == "manual"


def test_source_audit_accepts_explicit_sources_dir():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "custom", "jadx", "sources", "com", "example")
        os.makedirs(path)
        with open(os.path.join(path, "Api.java"), "w", encoding="utf-8") as handle:
            handle.write('class Api { String url = "http://api.target.io/login"; }')
        result = audit_sources("local-apk", tmp, sources_dir=os.path.join(tmp, "custom", "jadx", "sources"))
    assert result["ok"] is True
    assert result["scanned_files"] == 1
    assert result["roots"] == [os.path.join(tmp, "custom", "jadx", "sources")]


def test_traffic_audit_redacts_and_detects_integrity():
    records = [
        {
            "url": "http://api.target.io/login?phone=13800138000&sign=abc",
            "method": "POST",
            "req_headers": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
            "req_body": "password=Secret123&access_token=abcdefghijklmnop",
            "resp_headers": "Set-Cookie: sid=1; Path=/",
            "resp_body": '{"idcard":"110101199003071234"}',
            "status": 200,
            "time": 1.0,
        }
    ]
    result = audit_traffic(records)
    assert result["coverage"]["2.5.3"]["status"] == "fail"
    assert result["coverage"]["2.5.6"]["status"] == "fail"
    assert result["cleartext_urls"] == ["http://api.target.io/login?phone=***&sign=abc"]
    assert any("sign" in item for item in result["integrity_candidates"])
    text = json.dumps(result, ensure_ascii=False)
    assert "Secret123" not in text
    assert "13800138000" not in text
    assert "110101199003071234" not in text


class FakeSession:
    serial = "emulator-5554"
    analysis_dir = ""

    def __init__(self):
        self.proxy = None

    def shell(self, command, timeout=30):
        if command == "getprop":
            return {"output": "[ro.product.manufacturer]: [Google]\n[ro.product.model]: [sdk_gphone64]\n"
                              "[ro.build.version.release]: [14]\n[ro.build.version.sdk]: [34]\n"
                              "[ro.build.tags]: [release-keys]\n[ro.debuggable]: [0]\n"
                              "[ro.kernel.qemu]: [1]\n[ro.hardware]: [ranchu]\n"}
        if command.startswith("dumpsys package"):
            return {"output": "targetSdk=29\nminSdk=21\ndataDir=/data/user/0/com.example.app\n"
                              "pkgFlags=[ ALLOW_BACKUP ]\n"}
        if command == "su -c id":
            return {"output": ""}
        if command.startswith("run-as com.example.app id"):
            return {"output": "uid=10123(u0_a123) gid=10123(u0_a123)"}
        if "ls -ld" in command:
            return {"output": "drwxrwx--x 2 u0_a123 u0_a123 4096 2024-01-01 12:00 /data/user/0/com.example.app"}
        if "find /data/user/0" in command:
            return {"output": "-rw-rw-rw- 1 u0_a123 u0_a123 100 2024-01-01 12:00 /data/user/0/com.example.app/shared_prefs/auth.xml\n"
                              "-rw------- 1 u0_a123 u0_a123 20 2024-01-01 12:00 /data/user/0/com.example.app/files/a.txt"}
        if "grep -R" in command:
            return {"output": "/data/user/0/com.example.app/shared_prefs/auth.xml:3: token=abcdef123456"}
        if command == "logcat -d -t 500":
            return {"output": "01-01 12:00:00 I/App: password=Secret123"}
        return {"output": ""}


def test_device_audit_permissions_and_secrets():
    result = audit_device(FakeSession(), "com.example.app")
    assert result["environment"]["emulator"] is True
    assert result["environment"]["data_access"] == "run-as"
    assert result["package_flags"]["allow_backup"] is True
    assert result["file_count"] == 2
    assert result["coverage"]["2.9.1"]["status"] == "fail"
    assert result["coverage"]["2.2.3"]["status"] == "fail"
    assert result["coverage"]["2.9.3"]["status"] == "fail"
    assert result["secrets"]
    assert "Secret123" not in json.dumps(result, ensure_ascii=False)


def test_security_report_writes_markdown_and_json():
    with tempfile.TemporaryDirectory() as tmp:
        apk = os.path.join(tmp, "base.apk")
        _make_apk(apk)
        session = FakeSession()
        session.analysis_dir = tmp
        result = run_security_report(
            session,
            "com.example.app",
            apk_path=apk,
            include_source=False,
            include_device=False,
            include_traffic=False,
            output=os.path.join(tmp, "report.md"),
        )
        assert result["ok"] is True
        assert os.path.isfile(result["path"])
        assert os.path.isfile(result["json_path"])
        with open(result["path"], encoding="utf-8") as handle:
            text = handle.read()
        with open(result["json_path"], encoding="utf-8") as handle:
            payload = json.load(handle)
    assert "覆盖矩阵" in text
    assert "未测" in text
    assert result["statuses"]["not_tested"] > 0
    assert result["statuses"]["fail"] > 0
    assert payload["checklist"]["total"] == 41


def _axml(strings, body):
    data = b""
    offsets = []
    for text in strings:
        offsets.append(len(data))
        raw = text.encode("utf-16-le")
        data += bytes([len(text) & 0xFF, (len(text) >> 8) & 0xFF]) + raw + b"\x00\x00"
    start = 28 + 4 * len(strings)
    pool = (
        b"\x01\x00\x1c\x00"
        + (start + len(data)).to_bytes(4, "little")
        + len(strings).to_bytes(4, "little")
        + b"\x00\x00\x00\x00"
        + b"\x00\x00\x00\x00"
        + start.to_bytes(4, "little")
        + b"\x00\x00\x00\x00"
        + b"".join(offset.to_bytes(4, "little") for offset in offsets)
        + data
    )
    pool += b"\x00" * ((4 - len(pool) % 4) % 4)
    pool = pool[:4] + len(pool).to_bytes(4, "little") + pool[8:]
    total = 8 + len(pool) + len(body)
    return (
        b"\x03\x00\x08\x00"
        + total.to_bytes(4, "little")
        + pool
        + body
    )


def _start_tag(strings, name, attrs):
    body = b"\x02\x01\x24\x00" + (36 + 20 * len(attrs)).to_bytes(4, "little")
    body += b"\x01\x00\x00\x00\x00\x00\x00\x00"
    body += b"\xff\xff\xff\xff" + strings.index(name).to_bytes(4, "little")
    body += b"\x14\x00\x14\x00" + len(attrs).to_bytes(2, "little") + b"\x00\x00\x00\x00\x00\x00"
    android_ns = strings.index("http://schemas.android.com/apk/res/android")
    for key, value in attrs:
        ns = 0xFFFFFFFF if key == "package" else android_ns
        body += (
            ns.to_bytes(4, "little")
            + strings.index(key).to_bytes(4, "little")
            + strings.index(value).to_bytes(4, "little")
            + b"\x08\x00\x00\x03"
            + strings.index(value).to_bytes(4, "little")
        )
    return body


def _end_tag(strings, name):
    return b"\x03\x01\x18\x00" + (24).to_bytes(4, "little") + b"\x00" * 8 + b"\xff\xff\xff\xff" + strings.index(name).to_bytes(4, "little")


def test_binary_axml_parser():
    from src.security_audit import parse_manifest_document, parse_manifest

    strings = [
        "manifest", "package", "com.example.app", "application", "debuggable", "true",
        "http://schemas.android.com/apk/res/android",
    ]
    body = (
        _start_tag(strings, "manifest", [("package", "com.example.app")])
        + _start_tag(strings, "application", [("debuggable", "true")])
        + _end_tag(strings, "application")
        + _end_tag(strings, "manifest")
    )
    root = parse_manifest_document(_axml(strings, body))
    model = parse_manifest(root)
    assert model["package"] == "com.example.app"
    assert model["application"]["debuggable"] is True
