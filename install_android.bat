@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" "scripts\setup_android.py" %*
) else (
  python "scripts\setup_android.py" %*
)
exit /b %ERRORLEVEL%
