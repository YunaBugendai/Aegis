param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$AegisArgs
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPath = Join-Path $ProjectRoot ".venv"
$VenvPython = Join-Path $VenvPath "Scripts\python.exe"
$Requirements = Join-Path $ProjectRoot "requirements.txt"
$ProjectFile = Join-Path $ProjectRoot "pyproject.toml"
$Marker = Join-Path $VenvPath "aegis-requirements.sha256"

function Test-CompatiblePython {
    param([string]$Executable)

    if ([string]::IsNullOrWhiteSpace($Executable) -or -not (Test-Path -LiteralPath $Executable)) {
        return $null
    }

    $probe = & $Executable -c "import sys,struct; print('%s|%s|%s' % (sys.version_info[0], sys.version_info[1], struct.calcsize('P') * 8))" 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $probe) { return $null }

    $parts = "$probe".Trim().Split("|")
    if ($parts.Count -ne 3 -or $parts[0] -ne "3") { return $null }
    $minor = 0
    $bits = 0
    if (-not [int]::TryParse($parts[1], [ref]$minor) -or
        -not [int]::TryParse($parts[2], [ref]$bits)) { return $null }
    if ($minor -notin @(11, 12, 13, 14) -or $bits -ne 64) { return $null }

    return [pscustomobject]@{
        Path = [System.IO.Path]::GetFullPath($Executable)
        Version = "3.$minor"
    }
}

function Find-CompatiblePython {
    $launcher = Get-Command "py.exe" -ErrorAction SilentlyContinue
    if ($launcher) {
        foreach ($minor in @(14, 13, 12, 11)) {
            $candidate = & $launcher.Source "-3.$minor" -c "import sys; print(sys.executable)" 2>$null
            if ($LASTEXITCODE -eq 0 -and $candidate) {
                $valid = Test-CompatiblePython "$candidate".Trim()
                if ($valid) { return $valid }
            }
        }
    }

    $pythonCommand = Get-Command "python.exe" -ErrorAction SilentlyContinue
    if ($pythonCommand) {
        $valid = Test-CompatiblePython $pythonCommand.Source
        if ($valid) { return $valid }
    }

    throw "Aegis requires 64-bit CPython 3.11, 3.12, 3.13 or 3.14. Install a supported version and retry."
}

if (-not (Test-Path -LiteralPath $Requirements) -or -not (Test-Path -LiteralPath $ProjectFile)) {
    throw "Run this launcher from an Aegis source checkout containing requirements.txt and pyproject.toml."
}

if (Test-Path -LiteralPath $VenvPath) {
    if (-not (Test-Path -LiteralPath $VenvPython)) {
        throw "The existing .venv is incomplete. It was left untouched; remove it manually after checking its contents."
    }
    $runtime = Test-CompatiblePython $VenvPython
    if (-not $runtime) {
        throw "The existing .venv does not use supported 64-bit CPython 3.11-3.14. It was left untouched."
    }
}
else {
    $basePython = Find-CompatiblePython
    Write-Host "Creating Aegis virtual environment with Python $($basePython.Version)..."
    & $basePython.Path -m venv $VenvPath
    if ($LASTEXITCODE -ne 0) { throw "Could not create .venv. Check the Python installation." }
    $runtime = Test-CompatiblePython $VenvPython
    if (-not $runtime) { throw "The new virtual environment failed its Python version check." }
}

$requirementsHash = (Get-FileHash -LiteralPath $Requirements -Algorithm SHA256).Hash
$projectHash = (Get-FileHash -LiteralPath $ProjectFile -Algorithm SHA256).Hash
$expectedMarker = $requirementsHash + [Environment]::NewLine + $projectHash
$currentMarker = if (Test-Path -LiteralPath $Marker) { Get-Content -LiteralPath $Marker -Raw } else { "" }

if ($currentMarker.Trim() -ne $expectedMarker.Trim()) {
    Write-Host "Installing/updating Aegis dependencies..."
    & $VenvPython -m pip install -r $Requirements
    if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }

    & $VenvPython -m pip install --no-deps -e $ProjectRoot
    if ($LASTEXITCODE -ne 0) { throw "Aegis editable installation failed." }

    Set-Content -LiteralPath $Marker -Value $expectedMarker -NoNewline -Encoding UTF8
}

& $VenvPython -m aegis @AegisArgs
exit $LASTEXITCODE
