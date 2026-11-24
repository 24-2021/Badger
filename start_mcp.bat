@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" mcp_server.py %*
) else (
  python mcp_server.py %*
)
endlocal
