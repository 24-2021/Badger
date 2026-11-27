import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import apk_analysis


def _build_apk(path, bad_payload):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as bundle:
        bundle.writestr("assets/bad.xml", bad_payload)
        bundle.writestr("AndroidManifest.xml", "<manifest package='com.example.app'/>")


def test_scan_apk_survives_corrupt_entry(tmp_path):
    apk = tmp_path / "broken.apk"
    marker = b"CORRUPT_ME_PAYLOAD"
    _build_apk(str(apk), marker)
    raw = apk.read_bytes()
    index = raw.index(marker)
    # Flip one stored byte so the CRC check fails while the archive stays openable.
    apk.write_bytes(raw[:index] + b"X" + raw[index + 1:])

    rules = apk_analysis.compile_rules()
    findings, scanned, errors = apk_analysis.scan_apk(str(apk), rules)

    assert scanned == 1  # the healthy manifest is still scanned
    assert any("bad.xml" in message for message in errors)


def test_scan_apk_reports_oversized_entries(tmp_path, monkeypatch):
    apk = tmp_path / "big.apk"
    _build_apk(str(apk), b"x" * 4096)
    monkeypatch.setattr(apk_analysis, "MAX_FILE_BYTES", 1024)

    rules = apk_analysis.compile_rules()
    _findings, scanned, errors = apk_analysis.scan_apk(str(apk), rules)

    assert scanned == 1
    assert any("bad.xml" in message and "已跳过" in message for message in errors)


def test_scan_apk_rejects_non_zip_without_raising(tmp_path):
    fake = tmp_path / "fake.apk"
    fake.write_bytes(b"not a zip")
    findings, scanned, errors = apk_analysis.scan_apk(str(fake), apk_analysis.compile_rules())
    assert findings == [] and scanned == 0 and errors
