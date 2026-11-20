$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$repo = "YunaBugendai/Aegis"
$api = "https://api.github.com/repos/$repo/releases/latest"
$tempRoot = Join-Path $env:TEMP ("AegisSetup-" + [Guid]::NewGuid().ToString("N"))
$zipPath = Join-Path $tempRoot "aegis-latest-windows.zip"

try {
    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
    Write-Host "Aegis Latest Setup" -ForegroundColor Cyan
    Write-Host "Checking the latest stable GitHub release..."

    $release = Invoke-RestMethod -Uri $api -Headers @{
        "Accept" = "application/vnd.github+json"
        "User-Agent" = "Aegis-Installer"
    }
    if (-not $release -or $release.draft -or $release.prerelease) {
        throw "GitHub did not return a stable published release."
    }

    $asset = @($release.assets | Where-Object {
        $_.name -match '^aegis-.*-windows\.zip$'
    } | Select-Object -First 1)
    if ($asset.Count -eq 0) {
        throw "The latest release does not contain a Windows installation bundle."
    }

    Write-Host ("Latest version: " + $release.tag_name)
    Write-Host ("Downloading: " + $asset[0].name)
    Invoke-WebRequest -Uri $asset[0].browser_download_url -OutFile $zipPath -Headers @{
        "User-Agent" = "Aegis-Installer"
    }

    if ((Get-Item -LiteralPath $zipPath).Length -lt 1024) {
        throw "The downloaded installer bundle is unexpectedly small."
    }

    $bundle = Join-Path $tempRoot "bundle"
    Expand-Archive -LiteralPath $zipPath -DestinationPath $bundle -Force
    $installer = Get-ChildItem -LiteralPath $bundle -Filter "install.ps1" -File -Recurse |
        Select-Object -First 1
    if (-not $installer) {
        throw "The downloaded bundle does not contain install.ps1."
    }

    Write-Host "Starting the official release installer..."
    & powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $installer.FullName
    if ($LASTEXITCODE -ne 0) {
        throw "The release installer failed with exit code $LASTEXITCODE."
    }
    Write-Host "Aegis installation/update completed." -ForegroundColor Green
}
catch {
    Write-Error $_
    exit 1
}
finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
