#!/usr/bin/env python3
"""Build the macOS Badger.app (zipped) with an embedded ICNS icon."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / ".build"
ICON_PNG = BUILD / "icon-source.png"
ICON_ICNS = BUILD / "badger.icns"
DIST = ROOT / "dist"
VERSION = "1.3.6"


def _render_icon() -> None:
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QImage, QPainter
    from PySide6.QtSvg import QSvgRenderer

    source = ROOT / "icon.svg"
    renderer = QSvgRenderer(str(source))
    if not renderer.isValid():
        raise SystemExit(f"invalid SVG icon: {source}")

    image = QImage(1024, 1024, QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    renderer.render(painter)
    painter.end()
    if not image.save(str(ICON_PNG)):
        raise SystemExit(f"cannot write {ICON_PNG}")

    from PIL import Image

    with Image.open(ICON_PNG) as source_image:
        source_image.convert("RGBA").save(ICON_ICNS, format="ICNS")
    print(f"icon: {ICON_ICNS} ({ICON_ICNS.stat().st_size} bytes)")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    if sys.platform != "darwin":
        raise SystemExit("macOS app must be built on macOS")
    try:
        import PyInstaller  # noqa: F401
        import PIL  # noqa: F401
        import PySide6  # noqa: F401
    except ImportError as exc:
        raise SystemExit(
            f"missing build dependency: {exc}\n"
            "run: .venv/bin/python -m pip install -r requirements-dev.txt"
        )

    BUILD.mkdir(exist_ok=True)
    DIST.mkdir(exist_ok=True)
    _render_icon()

    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--clean",
        "--noconfirm",
        "--distpath",
        str(DIST),
        "--workpath",
        str(BUILD / "pyinstaller-mac"),
        str(ROOT / "packaging" / "badger_mac.spec"),
    ]
    print(" ".join(command))
    subprocess.run(command, cwd=ROOT, check=True)

    app = DIST / "Badger.app"
    if not app.is_dir():
        raise SystemExit(f"build finished without {app}")

    # ditto keeps symlinks and bundle metadata that plain zip would lose.
    arch = "arm64" if subprocess.check_output(["uname", "-m"], text=True).strip() == "arm64" else "x64"
    archive = DIST / f"Badger-v{VERSION}-macos-{arch}.zip"
    if archive.exists():
        archive.unlink()
    subprocess.run(
        ["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(app), str(archive)],
        check=True,
    )
    checksum = _sha256(archive)
    checksum_file = archive.with_name(archive.name + ".sha256")
    checksum_file.write_text(f"{checksum}  {archive.name}\n", encoding="ascii")
    size = sum(f.stat().st_size for f in app.rglob("*") if f.is_file())
    print(f"app: {app} ({size / 1024 / 1024:.1f} MiB)")
    print(f"zip: {archive} ({archive.stat().st_size / 1024 / 1024:.1f} MiB)")
    print(f"sha256: {checksum}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
