import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import automation


def test_matching_versions_give_no_warning(monkeypatch):
    monkeypatch.setattr(automation, "frida_module_version", lambda: "16.5.6")
    assert automation._frida_version_warning("/x/frida-server-16.5.6-android-arm64.xz") == ""


def test_mismatched_versions_name_both_versions_and_the_fix(monkeypatch):
    monkeypatch.setattr(automation, "frida_module_version", lambda: "16.5.6")
    text = automation._frida_version_warning("/x/frida-server-16.2.1-android-arm64.xz")
    assert "16.2.1" in text and "16.5.6" in text
    assert "frida-server-16.5.6-android-<abi>.xz" in text


def test_unknown_versions_do_not_produce_a_false_warning(monkeypatch):
    monkeypatch.setattr(automation, "frida_module_version", lambda: "")
    assert automation._frida_version_warning("/x/frida-server-16.2.1-android-arm64.xz") == ""
    monkeypatch.setattr(automation, "frida_module_version", lambda: "16.5.6")
    assert automation._frida_version_warning("/x/unrelated-name.xz") == ""
    assert automation._frida_version_warning("") == ""


def test_asset_fallback_still_picks_other_version_when_no_exact_match(monkeypatch):
    monkeypatch.setattr(automation, "frida_module_version", lambda: "16.5.6")
    monkeypatch.setattr(
        automation,
        "frida_server_assets",
        lambda: [{"file": "/x/frida-server-16.2.1-android-arm64.xz", "version": "16.2.1", "abi": "arm64", "size": 1}],
    )
    chosen = automation._asset_for_abi("arm64-v8a")
    assert chosen == "/x/frida-server-16.2.1-android-arm64.xz"
    assert automation._frida_version_warning(chosen)
