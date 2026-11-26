@echo off
setlocal
cd /d "%~dp0"
set "PATH=%~dp0platform-tools;%PATH%"

if /I "%~1"=="--check" goto check

if exist ".venv\Scripts\python.exe" goto deps
where py >nul 2>&1
if not errorlevel 1 (
  py -3 -m venv .venv
) else (
  python -m venv .venv
)
if errorlevel 1 (
  echo [ERROR] Python 3.9+ 未安装或无法创建 .venv
  exit /b 1
)

:deps
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 exit /b 1
if not exist "android-sdk" mkdir "android-sdk"
if not exist "android-avd" mkdir "android-avd"
".venv\Scripts\python.exe" "scripts\setup_android.py" --sdk-root "%~dp0android-sdk" --avd-home "%~dp0android-avd" %*
exit /b %ERRORLEVEL%

:check
if exist ".venv\Scripts\python.exe" goto check_venv
where py >nul 2>&1
if errorlevel 1 goto check_python
py -3 "scripts\setup_android.py" %*
exit /b %ERRORLEVEL%

:check_venv
".venv\Scripts\python.exe" "scripts\setup_android.py" %*
exit /b %ERRORLEVEL%

:check_python
python "scripts\setup_android.py" %*
exit /b %ERRORLEVEL%
