@echo off
setlocal
cd /d "%~dp0"
set "PATH=%~dp0platform-tools;%PATH%"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" main.py %*
) else (
  python main.py %*
)
endlocal
