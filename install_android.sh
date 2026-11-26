#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ "${1:-}" != "--check" ]; then
  mkdir -p android-sdk android-avd
fi
if [ -x ".venv/bin/python" ]; then
  exec ".venv/bin/python" scripts/setup_android.py \
    --sdk-root android-sdk --avd-home android-avd "$@"
fi
if [ -x ".venv/Scripts/python.exe" ]; then
  exec ".venv/Scripts/python.exe" scripts/setup_android.py \
    --sdk-root android-sdk --avd-home android-avd "$@"
fi
exec "${PYTHON:-python3}" scripts/setup_android.py \
  --sdk-root android-sdk --avd-home android-avd "$@"
