import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import jadx_setup


def test_bundled_launcher_is_found_and_relative(tmp_path):
    jadx = tmp_path / "tools" / "jadx"
    jre = tmp_path / "tools" / "jre17"
    launcher = jadx_setup.write_launcher(str(jadx), str(jre))
    assert os.path.isfile(launcher)
    assert jadx_setup.find_bundled_jadx(str(tmp_path)) == launcher
    text = open(launcher, encoding="utf-8").read()
    assert "jre17" in text
    if os.name == "nt":
        assert "%~dp0" in text
    else:
        assert "$DIR/" in text
