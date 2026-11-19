param(
    [Parameter(Mandatory=$true)][string]$BundleRoot,
    [Parameter(Mandatory=$true)][string]$InstallRoot,
    [Parameter(Mandatory=$true)][string]$PythonExe
)
$ErrorActionPreference = "Stop"
$BundleRoot = [System.IO.Path]::GetFullPath($BundleRoot)
$InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot)
$reportDir = Join-Path $InstallRoot "aegis-reports"
New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
$marker = Join-Path $reportDir "installer-preservation-check.txt"
[System.IO.File]::WriteAllText($marker, "keep me")
$version = (Get-Content -LiteralPath (Join-Path $BundleRoot "VERSION.txt") -Raw).Trim()
$installer = Join-Path $BundleRoot "install.ps1"
$shim = Join-Path $InstallRoot "bin\aegis.cmd"
$venvPython = Join-Path $InstallRoot ".venv\Scripts\python.exe"

function Invoke-Setup {
    & powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installer -NonInteractive -InstallRoot $InstallRoot -PythonExe $PythonExe
    if ($LASTEXITCODE -ne 0) { throw "Installer returned exit code $LASTEXITCODE" }
}

Invoke-Setup
if (-not (Test-Path -LiteralPath $marker)) { throw "First install deleted the report marker." }
if (-not (Test-Path -LiteralPath $shim)) { throw "The aegis command shim was not created." }
if (-not (Test-Path -LiteralPath $venvPython)) { throw "The isolated Python environment was not created." }
$output = & $shim --version 2>&1
if ($LASTEXITCODE -ne 0 -or -not ("$output" -match [regex]::Escape($version))) { throw "Unexpected installed version: $output" }
$before = (Get-Item -LiteralPath (Join-Path $InstallRoot ".venv\pyvenv.cfg")).LastWriteTimeUtc
Start-Sleep -Milliseconds 1200
Invoke-Setup
if (-not (Test-Path -LiteralPath $marker)) { throw "Update deleted the report marker." }
$after = (Get-Item -LiteralPath (Join-Path $InstallRoot ".venv\pyvenv.cfg")).LastWriteTimeUtc
if ($after -le $before) { throw "The update did not recreate the managed virtual environment." }
$output = & $shim --version 2>&1
if ($LASTEXITCODE -ne 0 -or -not ("$output" -match [regex]::Escape($version))) { throw "Unexpected updated version: $output" }
& $venvPython -c "import aegis, cryptography, jinja2, reportlab; from aegis.reporting import render_sarif"
if ($LASTEXITCODE -ne 0) { throw "An installed runtime dependency could not be imported." }
Write-Host "Windows installer smoke test passed."
