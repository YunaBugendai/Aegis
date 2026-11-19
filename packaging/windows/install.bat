@echo off
setlocal
title Aegis Offline Installer

set "PYTHON="
for /f "delims=" %%P in ('py -3.12 -c "import sys; print(sys.executable)" 2^>nul') do set "PYTHON=%%P"
if not defined PYTHON (
  for /f "delims=" %%P in ('py -3.11 -c "import sys; print(sys.executable)" 2^>nul') do set "PYTHON=%%P"
)
if not defined PYTHON (
  for /f "delims=" %%P in ('python -c "import sys; print(sys.executable if sys.version_info[:2] in ((3,11),(3,12)) else '')" 2^>nul') do set "PYTHON=%%P"
)
if not defined PYTHON (
  echo ERROR: Python 3.11 or 3.12 was not found.
  echo Install Python 3.11 or 3.12, then run this file again.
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

for /f "delims=" %%V in ('type "%~dp0VERSION.txt"') do set "VERSION=%%V"
if not defined VERSION (
  echo ERROR: VERSION.txt is missing or empty.
  pause
  exit /b 1
)

echo Installing Aegis %VERSION% and bundled dependencies...
"%PYTHON%" -m pip install --no-index --find-links "%~dp0wheels" "aegis-scanner==%VERSION%"
if errorlevel 1 (
  echo ERROR: Installation failed. No internet connection is used by this installer.
  pause
  exit /b 1
)

echo.
echo Aegis installed successfully.
echo Open a NEW Command Prompt and run: aegis --help
pause
