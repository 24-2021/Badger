#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
case "$(uname -s 2>/dev/null || true)" in
  MINGW*|MSYS*|CYGWIN*) ;;
  *) if [ -f android-sdk/env.sh ]; then
       # shellcheck disable=SC1091
       source android-sdk/env.sh
     fi ;;
esac
if [ -x .venv/bin/python ]; then
  exec .venv/bin/python mcp_server.py "$@"
fi
if [ -x .venv/Scripts/python.exe ]; then
  exec .venv/Scripts/python.exe mcp_server.py "$@"
fi
exec "${PYTHON:-python3}" mcp_server.py "$@"
