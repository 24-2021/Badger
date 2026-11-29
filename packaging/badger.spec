# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-file build for the Windows GUI.

Build through ``python scripts/build_exe.py`` so the ICO and version resource
are generated first.
"""
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
BUILD = ROOT / ".build"
ICON = BUILD / "badger.ico"
VERSION_FILE = ROOT / "packaging" / "version_info.txt"

datas = [
    (str(ROOT / "hook_scripts"), "hook_scripts"),
    (str(ROOT / "adbspy_static"), "adbspy_static"),
    (str(ROOT / "src" / "i18n_en.json"), "src"),
    (str(ROOT / "src" / "i18n_ru.json"), "src"),
    (str(ROOT / "icon.svg"), "."),
    (str(ICON), "."),
    (str(ROOT / "platform-tools" / "adb.exe"), "platform-tools"),
    (str(ROOT / "platform-tools" / "AdbWinApi.dll"), "platform-tools"),
    (str(ROOT / "platform-tools" / "AdbWinUsbApi.dll"), "platform-tools"),
    (str(ROOT / "platform-tools" / "NOTICE.txt"), "platform-tools"),
    (str(ROOT / "tools" / "frida-server"), "tools/frida-server"),
]

a = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=[
        "src.mcp_server",
        "Crypto.Cipher.AES",
        "Crypto.Cipher.ARC4",
        "Crypto.Cipher.DES",
        "Crypto.Cipher.DES3",
        "Crypto.Cipher.PKCS1_OAEP",
        "Crypto.Cipher.PKCS1_v1_5",
        "Crypto.Hash.SHA1",
        "Crypto.Hash.SHA256",
        "Crypto.PublicKey.RSA",
        "Crypto.Util.Padding",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "tkinter"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="Badger",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON),
    version=str(VERSION_FILE),
)
