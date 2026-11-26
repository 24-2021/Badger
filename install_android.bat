@echo off
setlocal
cd /d "%~dp0"
if /I not "%~1"=="--check" (
  if not exist "android-sdk" mkdir "android-sdk"
  if not exist "android-avd" mkdir "android-avd"
)
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" "scripts\setup_android.py" --sdk-root "%~dp0android-sdk" --avd-home "%~dp0android-avd" %*
) else (
  python "scripts\setup_android.py" --sdk-root "%~dp0android-sdk" --avd-home "%~dp0android-avd" %*
)
exit /b %ERRORLEVEL%
