@echo off
rem Run the bundled Android Debug Bridge from the project root.
"%~dp0platform-tools\adb.exe" %*
exit /b %ERRORLEVEL%
