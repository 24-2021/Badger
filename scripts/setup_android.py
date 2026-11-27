#!/usr/bin/env python3
"""CLI wrapper for :mod:`src.android_setup`.

``install_android.sh``/``.bat`` and ``install.sh``/``.bat`` keep calling this
file so existing instructions still work; the implementation lives in
``src/android_setup.py`` because the GUI also runs it in-process (a frozen
build ships no ``scripts/`` directory).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.android_setup import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
