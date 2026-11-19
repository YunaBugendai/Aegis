@echo off
setlocal
title Aegis Offline Installer

set "PYTHON="
for /f "delims=" %%P in ('py -3.12 -c "import sys; print(sys.executable)" 2^>nul') do set "PYTHON=%%P"
if not defined PYTHON (
  for /f "delims=" %%P in ('py -3.11 -c "import sys; print(sys.executable)" 2^>nul') do set "PYTHON=%%P"
)
if not defined PYTHON (
  echo ERROR: Python 3.11 or 3.12 was not found.
  echo Install Python 3.11 or 3.12 with the Python Launcher, then run this file again.
  pause
  exit /b 1
)

echo Using: "%PYTHON%"
"%PYTHON%" -m ensurepip --upgrade
if errorlevel 1 (
  echo ERROR: Could not initialize pip.
  pause
  exit /b 1
)

echo Installing Aegis and bundled dependencies...
"%PYTHON%" -m pip install --no-index --find-links "%~dp0wheels" "aegis-scanner==0.1.0"
if errorlevel 1 (
  echo ERROR: Installation failed. No internet connection is used by this installer.
  pause
  exit /b 1
)

echo.
echo Aegis installed successfully.
echo Open a NEW Command Prompt and run: aegis --help
pause
