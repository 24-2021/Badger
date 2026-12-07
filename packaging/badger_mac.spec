# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller macOS ``.app`` build for the GUI.

Build through ``python scripts/build_mac.py`` so the ICNS icon is generated
first.  The bundled ``platform-tools`` in the repository are Windows binaries,
so the macOS build does not ship adb; Badger finds Homebrew/SDK/PATH adb at
runtime (``brew install android-platform-tools``).
"""
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
BUILD = ROOT / ".build"
ICON = BUILD / "badger.icns"
VERSION = "1.3.7"

datas = [
    (str(ROOT / "hook_scripts"), "hook_scripts"),
    (str(ROOT / "adbspy_static"), "adbspy_static"),
    (str(ROOT / "src" / "i18n_en.json"), "src"),
    (str(ROOT / "src" / "i18n_ru.json"), "src"),
    (str(ROOT / "icon.svg"), "."),
    (str(ROOT / "tools" / "frida-server"), "tools/frida-server"),
]

a = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=[
        "src.mcp_server",
        "src.security_audit",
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
    [],
    exclude_binaries=True,
    name="Badger",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="Badger",
)

app = BUNDLE(
    coll,
    name="Badger.app",
    icon=str(ICON),
    bundle_identifier="com.badger.security",
    version=VERSION,
    info_plist={
        "CFBundleName": "Badger",
        "CFBundleDisplayName": "Badger",
        "CFBundleShortVersionString": VERSION,
        "NSHighResolutionCapable": True,
        "LSMinimumSystemVersion": "11.0",
    },
)
