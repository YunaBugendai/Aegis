@echo off
setlocal
title Aegis - Latest Setup

where gh.exe >nul 2>&1
if errorlevel 1 (
  echo ERROR: Aegis is hosted in a private GitHub repository.
  echo Install GitHub CLI, then run: gh auth login
  echo https://cli.github.com/
  pause
  exit /b 1
)

for /f "delims=" %%T in ('gh auth token 2^>nul') do set "AEGIS_GH_TOKEN=%%T"
if not defined AEGIS_GH_TOKEN (
  echo ERROR: No GitHub CLI authentication found.
  echo Run: gh auth login
  pause
  exit /b 1
)

set "BOOTSTRAP=%TEMP%\aegis-install-latest.ps1"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "$h = @{ Authorization = 'Bearer ' + $env:AEGIS_GH_TOKEN; Accept = 'application/vnd.github.raw'; 'X-GitHub-Api-Version' = '2022-11-28' }; Invoke-WebRequest -UseBasicParsing -Uri 'https://api.github.com/repos/YunaBugendai/Aegis/contents/packaging/windows/install-latest.ps1?ref=main' -Headers $h -OutFile (Join-Path $env:TEMP 'aegis-install-latest.ps1')
if errorlevel 1 (
  set "AEGIS_GH_TOKEN="
  echo ERROR: Could not download the latest installer script from GitHub.
  pause
  exit /b 1
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%BOOTSTRAP%"
set "RESULT=%ERRORLEVEL%"
set "AEGIS_GH_TOKEN="
del "%BOOTSTRAP%" >nul 2>&1
if not "%RESULT%"=="0" (
  echo.
  echo Aegis setup failed. Review the error above.
  pause
)
exit /b %RESULT%
