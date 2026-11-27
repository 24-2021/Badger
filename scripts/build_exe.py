#!/usr/bin/env python3
"""Build the Windows one-file Badger.exe with an embedded ICO resource."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / ".build"
ICON_PNG = BUILD / "icon-source.png"
ICON_ICO = BUILD / "badger.ico"
DIST = ROOT / "dist"
VERSION = "1.3.1"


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
        source_image.convert("RGBA").save(
            ICON_ICO,
            format="ICO",
            sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
        )
    print(f"icon: {ICON_ICO} ({ICON_ICO.stat().st_size} bytes)")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    if os.name != "nt":
        raise SystemExit("Windows exe must be built on Windows")
    try:
        import PyInstaller  # noqa: F401
        import PIL  # noqa: F401
        import PySide6  # noqa: F401
    except ImportError as exc:
        raise SystemExit(
            f"missing build dependency: {exc}\n"
            "run: .venv\\Scripts\\python.exe -m pip install -r requirements-dev.txt"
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
        str(BUILD / "pyinstaller"),
        str(ROOT / "packaging" / "badger.spec"),
    ]
    print(" ".join(command))
    subprocess.run(command, cwd=ROOT, check=True)

    exe = DIST / "Badger.exe"
    if not exe.is_file():
        raise SystemExit(f"build finished without {exe}")
    checksum = _sha256(exe)
    checksum_file = DIST / f"Badger-{VERSION}-win64.exe.sha256"
    checksum_file.write_text(f"{checksum}  Badger.exe\n", encoding="ascii")
    print(f"exe: {exe} ({exe.stat().st_size / 1024 / 1024:.1f} MiB)")
    print(f"sha256: {checksum}")
    print(f"checksum: {checksum_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
