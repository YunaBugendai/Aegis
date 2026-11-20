@echo off
setlocal
title Aegis - Latest Setup
set "BOOTSTRAP=%TEMP%\aegis-install-latest.ps1"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/YunaBugendai/Aegis/main/packaging/windows/install-latest.ps1' -OutFile '%BOOTSTRAP%'"
if errorlevel 1 (
  echo ERROR: Could not download the Aegis installer. Check your internet connection.
  pause
  exit /b 1
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%BOOTSTRAP%"
set "RESULT=%ERRORLEVEL%"
del "%BOOTSTRAP%" >nul 2>&1
if not "%RESULT%"=="0" (
  echo.
  echo Aegis setup failed. Review the error above.
  pause
)
exit /b %RESULT%
