import io
import os
import stat
import sys
import tarfile
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pathlib import Path

from src import android_setup

POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes only")


def _file(name, data=b"x", mode=0o644):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    return info, data


def _link(name, linkname, hard=False):
    info = tarfile.TarInfo(name)
    info.type = tarfile.LNKTYPE if hard else tarfile.SYMTYPE
    info.linkname = linkname
    return info, None


def _device(name):
    info = tarfile.TarInfo(name)
    info.type = tarfile.CHRTYPE
    info.devmajor = 1
    info.devminor = 3
    return info, None


def _make_tar(path, entries):
    with tarfile.open(path, "w:gz") as bundle:
        for info, data in entries:
            bundle.addfile(info, io.BytesIO(data) if data is not None else None)
    return Path(path)


def _empty(target):
    return list(Path(target).rglob("*")) == []


def test_tar_symlink_escaping_the_target_is_rejected(tmp_path):
    archive = _make_tar(tmp_path / "a.tar.gz", [_link("sdk/link", "../../../outside")])
    target = tmp_path / "out"
    with pytest.raises(SystemExit):
        android_setup.extract_archive(archive, target)
    assert _empty(target)


def test_tar_absolute_symlink_target_is_rejected(tmp_path):
    archive = _make_tar(tmp_path / "a.tar.gz", [_link("sdk/passwd", "/etc/passwd")])
    target = tmp_path / "out"
    with pytest.raises(SystemExit):
        android_setup.extract_archive(archive, target)
    assert _empty(target)


def test_tar_device_files_are_rejected(tmp_path):
    archive = _make_tar(tmp_path / "a.tar.gz", [_file("sdk/ok.txt"), _device("sdk/null")])
    target = tmp_path / "out"
    with pytest.raises(SystemExit):
        android_setup.extract_archive(archive, target)
    assert _empty(target)


def test_oversized_archives_are_refused_before_extracting(tmp_path, monkeypatch):
    monkeypatch.setattr(android_setup, "MAX_EXTRACT_BYTES", 1024)
    zip_path = tmp_path / "big.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("sdk/blob.bin", b"\x00" * 4096)
    tar_path = _make_tar(tmp_path / "big.tar.gz", [_file("sdk/blob.bin", b"\x00" * 4096)])
    for archive in (zip_path, tar_path):
        target = tmp_path / ("out_" + archive.suffix.strip("."))
        with pytest.raises(SystemExit):
            android_setup.extract_archive(archive, target)
        assert _empty(target)


@POSIX_ONLY
def test_valid_tar_with_internal_symlink_extracts_and_marks_tools_executable(tmp_path):
    archive = _make_tar(
        tmp_path / "ok.tar.gz",
        [_file("sdk/bin/adb", b"#!/bin/sh\n", mode=0o600), _link("sdk/latest", "bin")],
    )
    target = tmp_path / "out"
    android_setup.extract_archive(archive, target)
    assert (target / "sdk" / "latest").is_symlink()
    assert (target / "sdk" / "latest" / "adb").exists()
    assert os.access(target / "sdk" / "bin" / "adb", os.X_OK)


@POSIX_ONLY
@pytest.mark.skipif(not hasattr(tarfile, "data_filter"), reason="needs tarfile extraction filters")
def test_setuid_bits_are_stripped_from_extracted_files(tmp_path):
    archive = _make_tar(tmp_path / "suid.tar.gz", [_file("sdk/tool", b"x", mode=0o4755)])
    target = tmp_path / "out"
    android_setup.extract_archive(archive, target)
    mode = stat.S_IMODE(os.stat(target / "sdk" / "tool").st_mode)
    assert mode & 0o6000 == 0


def test_valid_zip_still_extracts(tmp_path):
    archive = tmp_path / "ok.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("sdk/readme.txt", "hello")
    target = tmp_path / "out"
    android_setup.extract_archive(archive, target)
    assert (target / "sdk" / "readme.txt").read_text(encoding="utf-8") == "hello"
