import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.setup_android import (  # noqa: E402
    cmdline_archive_url,
    image_package,
    sdk_proxy_args,
    sdk_root_args,
    sdkmanager_path,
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


def test_env_files_do_not_double_carriage_return(tmp_path):
    sdk = tmp_path / "sdk"
    avd = tmp_path / "avd"
    java = tmp_path / "jdk"
    write_env_files(sdk, avd, java)
    bat = (sdk / "env.bat").read_bytes()
    assert b"\r\r\n" not in bat
    assert b"ANDROID_AVD_HOME=" in bat
    assert (sdk / "env.sh").is_file()
