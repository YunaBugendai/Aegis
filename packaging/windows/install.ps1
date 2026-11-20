param(
    [switch]$NonInteractive,
    [string]$InstallRoot = "",
    [string]$PythonExe = ""
)
$ErrorActionPreference = "Stop"
$script:BundleRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:Version = (Get-Content -LiteralPath (Join-Path $script:BundleRoot "VERSION.txt") -Raw).Trim()
$script:StatusBox = $null
$script:SelectedPython = $null

if ([string]::IsNullOrWhiteSpace($script:Version)) { throw "VERSION.txt is missing or empty." }
if ([string]::IsNullOrWhiteSpace($InstallRoot)) { $InstallRoot = Join-Path $env:LOCALAPPDATA "Aegis" }
$InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot)

function Write-Status {
    param([string]$Message)
    if ($script:StatusBox) {
        $script:StatusBox.AppendText($Message + [Environment]::NewLine)
        $script:StatusBox.SelectionStart = $script:StatusBox.TextLength
        $script:StatusBox.ScrollToCaret()
        [System.Windows.Forms.Application]::DoEvents()
    } else { Write-Host $Message }
}

function Test-PythonCandidate {
    param([string]$Candidate)
    if ([string]::IsNullOrWhiteSpace($Candidate) -or -not (Test-Path -LiteralPath $Candidate)) { return $null }
    $probeCode = "import sys,struct; gil = (not hasattr(sys, '_is_gil_enabled')) or sys._is_gil_enabled(); print('%s|%s|%s|%s' % (sys.version_info[0], sys.version_info[1], struct.calcsize('P') * 8, 'gil' if gil else 'nogil'))"
    $probe = & $Candidate -c $probeCode 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $probe) { return $null }
    $parts = "$probe".Trim().Split("|")
    if ($parts.Count -ne 4 -or $parts[0] -ne "3" -or $parts[3] -ne "gil") { return $null }
    $minor = 0
    $bits = 0
    if (-not [int]::TryParse($parts[1], [ref]$minor) -or -not [int]::TryParse($parts[2], [ref]$bits)) { return $null }
    if ($minor -notin @(11, 12, 13, 14) -or $bits -ne 64) { return $null }
    return [pscustomobject]@{ Path = [System.IO.Path]::GetFullPath($Candidate); Version = "3.$minor"; Bits = $bits }
}

function Find-Python {
    if (-not [string]::IsNullOrWhiteSpace($PythonExe)) {
        $found = Test-PythonCandidate $PythonExe
        if (-not $found) { throw "The selected interpreter must be 64-bit CPython 3.11, 3.12, 3.13 or 3.14." }
        return $found
    }
    $launcher = Get-Command "py.exe" -ErrorAction SilentlyContinue
    if ($launcher) {
        foreach ($minor in @(14, 13, 12, 11)) {
            $version = "3.$minor"
            $candidate = & $launcher.Source "-$version" -c "import sys; print(sys.executable)" 2>$null
            if ($LASTEXITCODE -eq 0 -and $candidate) {
                $found = Test-PythonCandidate "$candidate".Trim()
                if ($found) { return $found }
            }
        }
    }
    $pythonCommand = Get-Command "python.exe" -ErrorAction SilentlyContinue
    if ($pythonCommand) {
        $found = Test-PythonCandidate $pythonCommand.Source
        if ($found) { return $found }
    }
    throw "64-bit Python 3.11, 3.12, 3.13 or 3.14 was not found. Install one and run this wizard again."
}

function Invoke-CheckedProcess {
    param([string]$Executable, [string[]]$Arguments, [string]$Description)
    Write-Status $Description
    $output = @(& $Executable @Arguments 2>&1)
    $code = $LASTEXITCODE
    foreach ($line in $output) {
        if (-not [string]::IsNullOrWhiteSpace("$line")) { Write-Status ("  " + "$line") }
    }
    if ($code -ne 0) { throw "$Description failed (exit code $code)." }
}

function Ensure-UserPath {
    param([string]$Directory)
    $target = [System.IO.Path]::GetFullPath($Directory).TrimEnd('\')
    $existing = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($existing)) {
        $entries = @($existing -split ";" | Where-Object {
            -not [string]::IsNullOrWhiteSpace($_) -and $_.Trim().TrimEnd('\') -ine $target
        })
    }
    [Environment]::SetEnvironmentVariable("Path", ((@($target) + $entries) -join ";"), "User")
    $env:Path = $target + ";" + $env:Path
    try {
        Add-Type -Namespace AegisEnvironment -Name NativeMethods -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError=true, CharSet=System.Runtime.InteropServices.CharSet.Auto)] public static extern System.IntPtr SendMessageTimeout(System.IntPtr hWnd, uint Msg, System.UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out System.UIntPtr lpdwResult);' -ErrorAction SilentlyContinue
        $result = [UIntPtr]::Zero
        [AegisEnvironment.NativeMethods]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, "Environment", 2, 5000, [ref]$result) | Out-Null
    } catch { Write-Status "PATH was saved; sign out and back in if new terminals do not see it." }
}

function Remove-LegacyUserInstall {
    param([string]$BasePython)
    try {
        $location = & $BasePython -c "import importlib.metadata as m; print(m.distribution('aegis-scanner').locate_file(''))" 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $location) { return }
        $locationPath = [System.IO.Path]::GetFullPath("$location".Trim())
        $profile = [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\') + '\'
        if ($locationPath.StartsWith($profile, [System.StringComparison]::OrdinalIgnoreCase)) {
            Invoke-CheckedProcess -Executable $BasePython -Arguments @("-m", "pip", "uninstall", "-y", "aegis-scanner") -Description "Removing the previous per-user pip installation"
        } else { Write-Status "A previous system-wide installation was left untouched." }
    } catch { Write-Status "Legacy-install cleanup was skipped: $($_.Exception.Message)" }
}

function Invoke-Install {
    $python = $script:SelectedPython
    $wheelDirectory = Join-Path $script:BundleRoot "wheels"
    # Accept the package wheel either in the bundle root or in its wheels subfolder.
    $packageWheel = Get-ChildItem -LiteralPath $script:BundleRoot -Filter "aegis_scanner-$($script:Version)-*.whl" -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $packageWheel) { throw "The Aegis $($script:Version) wheel is missing from the bundle." }
    $packageWheelDirectory = $packageWheel.DirectoryName
    if (-not (Test-Path -LiteralPath $InstallRoot)) { New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null }

    $venvPath = Join-Path $InstallRoot ".venv"
    $backupPath = $null
    if (Test-Path -LiteralPath $venvPath) {
        $existingPython = Join-Path $venvPath "Scripts\python.exe"
        if (-not (Test-Path -LiteralPath $existingPython)) { throw "An unrelated or incomplete .venv folder exists at $venvPath. It was not changed." }
        $isAegis = & $existingPython -c "import importlib.metadata as m; print('yes' if any(d.metadata.get('Name','').lower() == 'aegis-scanner' for d in m.distributions()) else 'no')" 2>$null
        if ($LASTEXITCODE -ne 0 -or "$isAegis".Trim() -ne "yes") { throw "The existing .venv does not contain Aegis. It was not changed." }
        $backupPath = Join-Path $InstallRoot (".venv.rollback-" + [Guid]::NewGuid().ToString("N"))
        Write-Status "Preserving the previous Aegis environment for rollback..."
        try { Move-Item -LiteralPath $venvPath -Destination $backupPath }
        catch { throw "Aegis may still be running. Close its terminals, then run the installer again. Details: $($_.Exception.Message)" }
    }

    try {
        Invoke-CheckedProcess -Executable $python.Path -Arguments @("-m", "venv", $venvPath) -Description "Creating the isolated Aegis environment with Python $($python.Version)"
        $venvPython = Join-Path $venvPath "Scripts\python.exe"
        if (-not (Test-Path -LiteralPath $venvPython)) { throw "Python did not create the expected virtual environment." }

        $installArgs = @("-m", "pip", "install", "--no-index", "--find-links", $wheelDirectory, "--find-links", $script:BundleRoot, "--find-links", $packageWheelDirectory, "aegis-scanner==$($script:Version)")
        Invoke-CheckedProcess -Executable $venvPython -Arguments $installArgs -Description "Installing Aegis $($script:Version) and its bundled dependencies"
        $verifyCode = "import aegis, cryptography, jinja2, reportlab; from aegis.reporting import render_sarif; print('Aegis runtime and report modules loaded')"
        Invoke-CheckedProcess -Executable $venvPython -Arguments @("-c", $verifyCode) -Description "Verifying the installation"
        Invoke-CheckedProcess -Executable $venvPython -Arguments @("-m", "aegis", "--version") -Description "Checking the Aegis command"

        $binPath = Join-Path $InstallRoot "bin"
        New-Item -ItemType Directory -Path $binPath -Force | Out-Null
        $shimPath = Join-Path $binPath "aegis.cmd"
        $shim = @'
@echo off
set "AEGIS_PYTHON=%~dp0..\.venv\Scripts\python.exe"
if not exist "%AEGIS_PYTHON%" (
  echo Aegis environment not found. Run install.bat from the release bundle.
  exit /b 1
)
"%AEGIS_PYTHON%" -m aegis %*
exit /b %ERRORLEVEL%
'@
        [System.IO.File]::WriteAllText($shimPath, $shim, ([System.Text.UTF8Encoding]::new($false)))
        Ensure-UserPath -Directory $binPath
        Remove-LegacyUserInstall -BasePython $python.Path
        [System.IO.File]::WriteAllText((Join-Path $InstallRoot "VERSION.txt"), $script:Version + [Environment]::NewLine, ([System.Text.UTF8Encoding]::new($false)))

        if ($backupPath -and (Test-Path -LiteralPath $backupPath)) {
            try { Remove-Item -LiteralPath $backupPath -Recurse -Force }
            catch { Write-Status "The previous environment backup remains at $backupPath" }
        }
        Write-Status ""
        Write-Status "Aegis $($script:Version) is ready."
        Write-Status "Reports and files outside .venv were left untouched."
        Write-Status "Open a NEW Command Prompt and run: aegis --help"
    } catch {
        Write-Status "Installation failed. Restoring the previous environment..."
        if (Test-Path -LiteralPath $venvPath) { Remove-Item -LiteralPath $venvPath -Recurse -Force -ErrorAction SilentlyContinue }
        if ($backupPath -and (Test-Path -LiteralPath $backupPath)) {
            try {
                Move-Item -LiteralPath $backupPath -Destination $venvPath
                Write-Status "The previous Aegis environment was restored."
            } catch {
                throw "Installation failed and automatic rollback could not complete. Previous files remain at $backupPath. Original error: $($_.Exception.Message)"
            }
        }
        throw
    }
}

try {
    $script:SelectedPython = Find-Python
    Write-Status "Found Python $($script:SelectedPython.Version) (64-bit)."
} catch {
    if ($NonInteractive) { throw }
    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Aegis Setup", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
    exit 1
}

if ($NonInteractive) {
    try { Invoke-Install; exit 0 }
    catch { Write-Error $_; exit 1 }
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$form = New-Object System.Windows.Forms.Form
$form.Text = "Aegis Setup - $($script:Version)"
$form.StartPosition = "CenterScreen"
$form.Size = New-Object System.Drawing.Size(660, 500)
$form.MinimumSize = New-Object System.Drawing.Size(660, 500)
$form.MaximumSize = New-Object System.Drawing.Size(660, 500)
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false

$title = New-Object System.Windows.Forms.Label
$title.Text = "Install or update Aegis"
$title.Font = New-Object System.Drawing.Font("Segoe UI", 16, [System.Drawing.FontStyle]::Bold)
$title.Location = New-Object System.Drawing.Point(22, 18)
$title.Size = New-Object System.Drawing.Size(600, 32)
$form.Controls.Add($title)

$details = New-Object System.Windows.Forms.Label
$newline = [Environment]::NewLine
$details.Text = "Version: $($script:Version)$newline" + "Python: $($script:SelectedPython.Version) (64-bit)$newline" + "Location: $InstallRoot$newline$newline" + "This wizard manages Aegis's private .venv. It does not delete reports, audit logs or other files in the installation folder. The bundled wheels are installed offline."
$details.Font = New-Object System.Drawing.Font("Segoe UI", 9)
$details.Location = New-Object System.Drawing.Point(24, 62)
$details.Size = New-Object System.Drawing.Size(600, 116)
$form.Controls.Add($details)

$script:StatusBox = New-Object System.Windows.Forms.TextBox
$script:StatusBox.Multiline = $true
$script:StatusBox.ReadOnly = $true
$script:StatusBox.ScrollBars = "Vertical"
$script:StatusBox.Font = New-Object System.Drawing.Font("Consolas", 9)
$script:StatusBox.Location = New-Object System.Drawing.Point(24, 186)
$script:StatusBox.Size = New-Object System.Drawing.Size(600, 205)
$form.Controls.Add($script:StatusBox)

$startButton = New-Object System.Windows.Forms.Button
$startButton.Text = "Install / Update"
$startButton.Location = New-Object System.Drawing.Point(390, 405)
$startButton.Size = New-Object System.Drawing.Size(145, 34)
$startButton.Add_Click({
    $startButton.Enabled = $false
    $cancelButton.Enabled = $false
    try {
        Invoke-Install
        [System.Windows.Forms.MessageBox]::Show("Aegis $($script:Version) installed successfully.$newline$newline" + "Open a NEW Command Prompt and run: aegis --help", "Aegis Setup", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
        $form.Close()
    } catch {
        Write-Status ("ERROR: " + $_.Exception.Message)
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Aegis Setup - Installation failed", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
        $startButton.Enabled = $true
        $cancelButton.Enabled = $true
    }
})
$form.Controls.Add($startButton)

$cancelButton = New-Object System.Windows.Forms.Button
$cancelButton.Text = "Cancel"
$cancelButton.Location = New-Object System.Drawing.Point(545, 405)
$cancelButton.Size = New-Object System.Drawing.Size(79, 34)
$cancelButton.Add_Click({ $form.Close() })
$form.Controls.Add($cancelButton)

$form.Add_Shown({ $form.Activate() })
[void]$form.ShowDialog()
