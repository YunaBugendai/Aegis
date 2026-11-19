@echo off
setlocal
title Aegis Setup
if not exist "%~dp0install.ps1" (
  echo ERROR: install.ps1 is missing from this release bundle.
  pause
  exit /b 1
)
if not exist "%~dp0VERSION.txt" (
  echo ERROR: VERSION.txt is missing from this release bundle.
  pause
  exit /b 1
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" (
  echo.
  echo Aegis setup did not complete. Review the error above.
  pause
)
exit /b %RESULT%
