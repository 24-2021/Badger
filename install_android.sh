#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ -x ".venv/bin/python" ]; then
  exec ".venv/bin/python" scripts/setup_android.py "$@"
fi
if [ -x ".venv/Scripts/python.exe" ]; then
  exec ".venv/Scripts/python.exe" scripts/setup_android.py "$@"
fi
exec "${PYTHON:-python3}" scripts/setup_android.py "$@"
