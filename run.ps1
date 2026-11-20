param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$AegisArgs
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$Requirements = Join-Path $ProjectRoot "requirements.txt"
$ProjectFile = Join-Path $ProjectRoot "pyproject.toml"
$Marker = Join-Path $ProjectRoot ".venv\aegis-requirements.sha256"

if (-not (Test-Path -LiteralPath $Requirements) -or -not (Test-Path -LiteralPath $ProjectFile)) {
    throw "Run this launcher from an Aegis source checkout containing requirements.txt and pyproject.toml."
}

if (-not (Test-Path -LiteralPath $VenvPython)) {
    Write-Host "Creating Aegis virtual environment..."
    & python -m venv (Join-Path $ProjectRoot ".venv")
    if ($LASTEXITCODE -ne 0) { throw "Could not create .venv. Check that Python 3.11-3.14 is installed." }
}

$VenvPython = (Resolve-Path -LiteralPath $VenvPython).Path
$requirementsHash = (Get-FileHash -LiteralPath $Requirements -Algorithm SHA256).Hash
$projectHash = (Get-FileHash -LiteralPath $ProjectFile -Algorithm SHA256).Hash
$expectedMarker = $requirementsHash + [Environment]::NewLine + $projectHash

$currentMarker = if (Test-Path -LiteralPath $Marker) { Get-Content -LiteralPath $Marker -Raw } else { "" }
if ($currentMarker.Trim() -ne $expectedMarker.Trim()) {
    Write-Host "Installing/updating Aegis dependencies (only when project requirements change)..."
    & $VenvPython -m pip install -r $Requirements
    if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }
    & $VenvPython -m pip install --no-deps -e $ProjectRoot
    if ($LASTEXITCODE -ne 0) { throw "Aegis editable installation failed." }
    Set-Content -LiteralPath $Marker -Value $expectedMarker -NoNewline -Encoding UTF8
}

& $VenvPython -m aegis @AegisArgs
exit $LASTEXITCODE
