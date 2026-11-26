#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"
VENV_PY=".venv/bin/python"
if [ ! -x "$VENV_PY" ] && [ -x ".venv/Scripts/python.exe" ]; then
  VENV_PY=".venv/Scripts/python.exe"
fi
if [ ! -x "$VENV_PY" ]; then
  if ! command -v "$PYTHON" >/dev/null 2>&1; then
    echo "[ERROR] 未找到 $PYTHON，请安装 Python 3.9+" >&2
    exit 1
  fi
fi

if [ "${1:-}" = "--check" ]; then
  if [ -x "$VENV_PY" ]; then
    exec "$VENV_PY" scripts/setup_android.py "$@"
  fi
  exec "$PYTHON" scripts/setup_android.py "$@"
fi

if [ ! -x "$VENV_PY" ]; then
  "$PYTHON" -m venv .venv
  if [ -x ".venv/bin/python" ]; then
    VENV_PY=".venv/bin/python"
  else
    VENV_PY=".venv/Scripts/python.exe"
  fi
fi
"$VENV_PY" -m pip install --upgrade pip
"$VENV_PY" -m pip install -r requirements.txt
mkdir -p android-sdk android-avd
exec "$VENV_PY" scripts/setup_android.py \
  --sdk-root android-sdk --avd-home android-avd "$@"
