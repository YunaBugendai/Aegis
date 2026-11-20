@echo off
setlocal
title Aegis - Latest Setup
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-latest.ps1"
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" (
  echo.
  echo Aegis setup failed. Review the error above.
  pause
)
exit /b %RESULT%
