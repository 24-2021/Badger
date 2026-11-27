import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.app_paths import HAR_EXTENSIONS, REPORT_EXTENSIONS, resolve_output_path
from src.automation import AutomationError, AutomationSession
from src.security_audit import run_security_report

POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="symlinks need POSIX")


def test_expected_extensions_are_accepted_case_insensitively(tmp_path):
    assert resolve_output_path(str(tmp_path / "r.md"), REPORT_EXTENSIONS).endswith("r.md")
    assert resolve_output_path(str(tmp_path / "C.HAR"), HAR_EXTENSIONS).endswith("C.HAR")


def test_startup_and_key_files_are_rejected(tmp_path):
    for name in (".zshrc", ".bashrc", "authorized_keys", "id_rsa", "cron.sh", "noext"):
        with pytest.raises(ValueError):
            resolve_output_path(str(tmp_path / name), REPORT_EXTENSIONS)


def test_directories_and_empty_paths_are_rejected(tmp_path):
    folder = tmp_path / "out.md"
    folder.mkdir()
    with pytest.raises(ValueError):
        resolve_output_path(str(folder), REPORT_EXTENSIONS)
    with pytest.raises(ValueError):
        resolve_output_path("   ", REPORT_EXTENSIONS)


@POSIX_ONLY
def test_symlink_targets_are_rejected(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    link = tmp_path / "report.md"
    link.symlink_to(victim)
    with pytest.raises(ValueError):
        resolve_output_path(str(link), REPORT_EXTENSIONS)
    assert victim.read_text(encoding="utf-8") == "keep"


def test_security_report_rejects_bad_output_before_doing_any_work(tmp_path):
    session = SimpleNamespace(analysis_dir=str(tmp_path))
    bad = tmp_path / ".zshrc"
    with pytest.raises(ValueError):
        run_security_report(session, "com.example.app", output=str(bad))
    assert not bad.exists()


class _Proxy:
    def export_har(self, path):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{}")
        return path

    def records(self):
        return []


def _session(tmp_path):
    session = AutomationSession(on_event=lambda event: None, analysis_dir=str(tmp_path))
    session.proxy = _Proxy()
    return session


def test_har_export_rejects_non_har_destination(tmp_path):
    session = _session(tmp_path)
    bad = tmp_path / "authorized_keys"
    with pytest.raises(AutomationError):
        session.proxy_export_har(str(bad))
    assert not bad.exists()
    session.close()


def test_har_export_default_and_explicit_paths_still_work(tmp_path):
    session = _session(tmp_path)
    default = session.proxy_export_har("")
    assert default["path"].endswith(".har") and os.path.isfile(default["path"])
    explicit = session.proxy_export_har(str(tmp_path / "mine.har"))
    assert os.path.isfile(explicit["path"])
    session.close()
