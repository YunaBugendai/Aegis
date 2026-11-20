$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$repo = "YunaBugendai/Aegis"
$api = "https://api.github.com/repos/$repo/releases/latest"
$tempRoot = Join-Path $env:TEMP ("AegisSetup-" + [Guid]::NewGuid().ToString("N"))
$zipPath = Join-Path $tempRoot "aegis-latest-windows.zip"

try {
    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
    Write-Host "Aegis Latest Setup" -ForegroundColor Cyan

    # This repository is private. Reuse the user's GitHub CLI login instead of
    # embedding a credential in the installer or asking for a token in plaintext.
    $token = $env:AEGIS_GH_TOKEN
    if ([string]::IsNullOrWhiteSpace($token)) { $token = $env:GH_TOKEN }
    if ([string]::IsNullOrWhiteSpace($token)) {
        $gh = Get-Command "gh.exe" -ErrorAction SilentlyContinue
        if ($gh) {
            $token = & $gh.Source auth token 2>$null
            if ($LASTEXITCODE -ne 0) { $token = $null }
        }
    }
    if ([string]::IsNullOrWhiteSpace($token)) {
        throw "This repository is private. Install GitHub CLI and run 'gh auth login', then start the installer again."
    }

    $headers = @{
        "Accept" = "application/vnd.github+json"
        "User-Agent" = "Aegis-Installer"
        "Authorization" = "Bearer $token"
        "X-GitHub-Api-Version" = "2022-11-28"
    }
    Write-Host "Checking the latest stable GitHub release..."
    $release = Invoke-RestMethod -Uri $api -Headers $headers
    if (-not $release -or $release.draft -or $release.prerelease) {
        throw "GitHub did not return a stable published release."
    }

    $asset = @($release.assets | Where-Object {
        $_.name -match '^aegis-.*-windows\.zip$'
    } | Select-Object -First 1)
    if ($asset.Count -eq 0) {
        throw "The latest release does not contain a Windows installation bundle."
    }

    $digest = "$($asset[0].digest)"
    if ($digest -notmatch '^sha256:([0-9a-fA-F]{64})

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
) {
        throw "The selected release asset does not publish a SHA-256 digest. Refusing to install an unverifiable package."
    }
    $expectedHash = $Matches[1]

    Write-Host ("Latest version: " + $release.tag_name)
    Write-Host ("Downloading: " + $asset[0].name)
    $downloadHeaders = @{
        "Accept" = "application/octet-stream"
        "User-Agent" = "Aegis-Installer"
        "Authorization" = "Bearer $token"
        "X-GitHub-Api-Version" = "2022-11-28"
    }
    $assetApi = "https://api.github.com/repos/$repo/releases/assets/$($asset[0].id)"
    Invoke-WebRequest -UseBasicParsing -Uri $assetApi -OutFile $zipPath -Headers $downloadHeaders

    $download = Get-Item -LiteralPath $zipPath
    if ($download.Length -ne [long]$asset[0].size -or $download.Length -lt 1024) {
        throw "The downloaded installer bundle size does not match the GitHub release metadata."
    }
    $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
    if ($actualHash -ine $expectedHash) {
        throw "SHA-256 verification failed. The downloaded bundle was not installed."
    }
    Write-Host "SHA-256 integrity check passed." -ForegroundColor Green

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
