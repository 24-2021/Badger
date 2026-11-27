import io
import os
import sys
import tarfile
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import jadx_setup


def _noop_log(_message):
    return None


def test_extract_rejects_zip_path_traversal(tmp_path):
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("../evil.txt", "x")
    target = tmp_path / "target"
    with pytest.raises(RuntimeError):
        jadx_setup._extract_flatten(str(archive), str(target), _noop_log)
    assert not (tmp_path / "evil.txt").exists()
    assert not target.exists()


def test_extract_rejects_tar_traversal_and_escaping_symlink(tmp_path):
    traversal = tmp_path / "traversal.tar.gz"
    with tarfile.open(traversal, "w:gz") as bundle:
        info = tarfile.TarInfo("../evil.txt")
        info.size = 1
        bundle.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(RuntimeError):
        jadx_setup._extract_flatten(str(traversal), str(tmp_path / "t1"), _noop_log)

    symlink = tmp_path / "symlink.tar.gz"
    with tarfile.open(symlink, "w:gz") as bundle:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../outside"
        bundle.addfile(info)
    with pytest.raises(RuntimeError):
        jadx_setup._extract_flatten(str(symlink), str(tmp_path / "t2"), _noop_log)
    assert not (tmp_path / "evil.txt").exists()


def test_extract_empty_archive_keeps_previous_install(tmp_path):
    archive = tmp_path / "empty.zip"
    zipfile.ZipFile(archive, "w").close()
    target = tmp_path / "jadx"
    target.mkdir()
    (target / "marker.txt").write_text("keep", encoding="utf-8")
    with pytest.raises(RuntimeError):
        jadx_setup._extract_flatten(str(archive), str(target), _noop_log)
    assert (target / "marker.txt").read_text(encoding="utf-8") == "keep"


def test_extract_flattens_single_top_level_dir_and_replaces_old(tmp_path):
    archive = tmp_path / "ok.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("pkg/bin/tool", "new")
    target = tmp_path / "jadx"
    target.mkdir()
    (target / "stale.txt").write_text("old", encoding="utf-8")
    jadx_setup._extract_flatten(str(archive), str(target), _noop_log)
    assert (target / "bin" / "tool").read_text(encoding="utf-8") == "new"
    assert not (target / "stale.txt").exists()


class _FakeResponse:
    def __init__(self, data, declared):
        self._data = io.BytesIO(data)
        self.headers = {"Content-Length": str(declared)}

    def read(self, size=-1):
        return self._data.read(size)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


class _FakeOpener:
    def __init__(self, response):
        self._response = response

    def open(self, _url, timeout=0):
        return self._response


def test_download_rejects_truncated_body_and_leaves_no_files(tmp_path, monkeypatch):
    opener = _FakeOpener(_FakeResponse(b"abc", declared=10))
    monkeypatch.setattr(jadx_setup.urllib.request, "build_opener", lambda *a, **k: opener)
    destination = tmp_path / "jadx.zip"
    with pytest.raises(RuntimeError):
        jadx_setup._download("https://example.invalid/jadx.zip", str(destination), _noop_log)
    assert not destination.exists()
    assert not (tmp_path / "jadx.zip.part").exists()


def test_download_complete_body_is_saved(tmp_path, monkeypatch):
    opener = _FakeOpener(_FakeResponse(b"abcdef", declared=6))
    monkeypatch.setattr(jadx_setup.urllib.request, "build_opener", lambda *a, **k: opener)
    destination = tmp_path / "jadx.zip"
    jadx_setup._download("https://example.invalid/jadx.zip", str(destination), _noop_log)
    assert destination.read_bytes() == b"abcdef"
    assert not (tmp_path / "jadx.zip.part").exists()
