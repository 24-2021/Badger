import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import setup_android  # noqa: E402
from scripts.setup_android import (  # noqa: E402
    _avd_problem,
    _check_archive_member,
    adoptium_url,
    check,
    cmdline_archive_url,
    detect_region,
    image_package,
    install_packages,
    sdk_env,
    sdk_proxy_args,
    sdk_root_args,
    sdkmanager_path,
    source_for_region,
    write_env_files,
)


def test_image_package_selects_api_and_abi():
    package = image_package(34)
    assert package.startswith("system-images;android-34;google_apis;")
    assert package.endswith(("x86_64", "arm64-v8a"))


def test_sdk_root_arg_uses_equals_form(tmp_path):
    assert sdk_root_args(tmp_path) == [f"--sdk_root={tmp_path}"]


def test_sdk_proxy_args_parse_host_and_port():
    args = sdk_proxy_args("http://127.0.0.1:7897")
    assert args == ["--proxy=http", "--proxy_host=127.0.0.1", "--proxy_port=7897"]
    assert sdk_proxy_args("") == []


def test_installer_paths_and_archive_url_are_consistent(tmp_path):
    manager = sdkmanager_path(tmp_path)
    assert manager.name in ("sdkmanager", "sdkmanager.bat")
    assert manager.parent.parent.name == "latest"
    assert cmdline_archive_url().endswith("_latest.zip")


def test_region_selects_china_mirror_and_official_fallback():
    china = source_for_region("cn")
    assert china.mirror is True
    assert cmdline_archive_url("CN").startswith(
        "https://mirrors.cloud.tencent.com/AndroidSDK/"
    )
    assert "mirrors.tuna.tsinghua.edu.cn" in adoptium_url("CN")

    official = source_for_region("US")
    assert official.mirror is False
    assert cmdline_archive_url("US").startswith("https://dl.google.com/")
    assert adoptium_url("US").startswith("https://api.adoptium.net/")


def test_sdk_env_only_sets_mirror_for_mirror_source(tmp_path):
    source = source_for_region("CN")
    env = sdk_env(
        tmp_path / "sdk",
        tmp_path / "jdk",
        tmp_path / "avd",
        sdk_base=source.base_url,
    )
    assert env["SDK_TEST_BASE_URL"] == source.base_url

    official = sdk_env(tmp_path / "sdk", tmp_path / "jdk", tmp_path / "avd")
    assert "SDK_TEST_BASE_URL" not in official


def test_detect_region_parses_cloudflare_trace_and_falls_back(monkeypatch):
    calls = []

    def fake_fetch(url, **kwargs):
        calls.append(url)
        if "ipinfo" in url:
            raise OSError("blocked")
        if "cloudflare" in url:
            return "fl=1\nloc=CN\nts=1\n"
        return ""

    monkeypatch.setattr(setup_android, "_fetch_text", fake_fetch)
    assert detect_region() == "CN"
    assert len(calls) == 2


def test_detect_region_returns_empty_without_network(monkeypatch):
    def offline(url, **kwargs):
        raise OSError("offline")

    monkeypatch.setattr(setup_android, "_fetch_text", offline)
    assert detect_region() == ""


def test_install_packages_falls_back_to_official_on_mirror_failure(
    tmp_path, monkeypatch
):
    bases = []

    def fake_run(command, **kwargs):
        bases.append(kwargs["env"].get("SDK_TEST_BASE_URL"))
        if len(bases) == 1:
            raise SystemExit("mirror unavailable")

    monkeypatch.setattr(setup_android, "run", fake_run)
    install_packages(
        tmp_path / "sdk",
        tmp_path / "jdk",
        tmp_path / "avd",
        34,
        proxy="",
        dry_run=False,
        region="CN",
    )
    assert bases == ["https://mirrors.cloud.tencent.com/AndroidSDK/", None]


def test_env_files_do_not_double_carriage_return(tmp_path):
    sdk = tmp_path / "sdk"
    avd = tmp_path / "avd"
    java = tmp_path / "jdk"
    write_env_files(sdk, avd, java)
    bat = (sdk / "env.bat").read_bytes()
    assert b"\r\r\n" not in bat
    assert b"ANDROID_AVD_HOME=" in bat
    assert (sdk / "env.sh").is_file()


def test_env_files_follow_project_move(tmp_path):
    sdk = tmp_path / "sdk"
    avd = tmp_path / "android-avd"
    java = sdk / "jdk"
    write_env_files(sdk, avd, java)
    bat = (sdk / "env.bat").read_text(encoding="utf-8")
    sh = (sdk / "env.sh").read_text(encoding="utf-8")
    assert str(tmp_path) not in bat
    assert str(tmp_path) not in sh
    assert "ANDROID_AVD_HOME" in bat and "..\\android-avd" in bat
    assert "ANDROID_AVD_HOME" in sh and "../android-avd" in sh


def test_check_archive_member_rejects_escape(tmp_path):
    with pytest.raises(SystemExit):
        _check_archive_member(tmp_path, "../outside.bin")
    _check_archive_member(tmp_path, "sdk/platform-tools/adb")


def test_avd_problem_requires_directory_and_config(tmp_path):
    name = "badger-api34"
    assert _avd_problem(tmp_path, name) == "缺少 .ini"
    (tmp_path / f"{name}.ini").write_text("target=android-34\n", encoding="utf-8")
    assert _avd_problem(tmp_path, name) == "缺少 .avd 目录"
    (tmp_path / f"{name}.avd").mkdir()
    assert _avd_problem(tmp_path, name) == "缺少 config.ini"
    (tmp_path / f"{name}.avd" / "config.ini").write_text("abi.type=x86_64\n", encoding="utf-8")
    assert _avd_problem(tmp_path, name) == ""


def test_check_requires_image_and_complete_avd(tmp_path, monkeypatch):
    sdk = tmp_path / "sdk"
    avd = tmp_path / "avd"
    emulator = sdk / "emulator" / ("emulator.exe" if os.name == "nt" else "emulator")
    emulator.parent.mkdir(parents=True)
    emulator.write_text("", encoding="utf-8")
    manager = sdkmanager_path(sdk)
    manager.parent.mkdir(parents=True)
    manager.write_text("", encoding="utf-8")
    image_dir = setup_android._system_image_dir(sdk, 34)
    image_dir.mkdir(parents=True)
    (image_dir / "system.img").write_text("", encoding="utf-8")
    monkeypatch.setattr(setup_android, "find_existing_java", lambda: (None, 17))
    assert check(sdk, avd, 34) == 0
    assert check(sdk, avd, 34, require_avd=True) == 1
    avd.mkdir()
    (avd / "badger-api34.ini").write_text("", encoding="utf-8")
    (avd / "badger-api34.avd").mkdir()
    (avd / "badger-api34.avd" / "config.ini").write_text("", encoding="utf-8")
    assert check(sdk, avd, 34, require_avd=True) == 0


def test_create_avd_replaces_incomplete_config(tmp_path, monkeypatch):
    sdk = tmp_path / "sdk"
    avd = tmp_path / "avd"
    name = "badger-api34"
    avd.mkdir()
    (avd / f"{name}.ini").write_text("target=android-34\n", encoding="utf-8")
    (avd / f"{name}.avd").mkdir()
    marker = avd / f"{name}.avd" / "old.txt"
    marker.write_text("stale", encoding="utf-8")

    monkeypatch.setattr(setup_android, "sdk_env", lambda *args: {})
    monkeypatch.setattr(setup_android, "avdmanager_path", lambda root: tmp_path / "avdmanager")

    def fake_run(*args, **kwargs):
        target = avd / f"{name}.avd"
        target.mkdir(exist_ok=True)
        (target / "config.ini").write_text("abi.type=x86_64\n", encoding="utf-8")
        (avd / f"{name}.ini").write_text("target=android-34\n", encoding="utf-8")

    monkeypatch.setattr(setup_android, "run", fake_run)
    setup_android.create_avd(
        sdk,
        tmp_path / "jdk",
        avd,
        name,
        34,
        force=False,
        dry_run=False,
    )
    assert not marker.exists()
    assert (avd / f"{name}.avd" / "config.ini").is_file()
