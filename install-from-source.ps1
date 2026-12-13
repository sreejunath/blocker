<#
.SYNOPSIS
    One-step Easy Installer for Crosopide Blocker (Developed by Sreejunath).
    Installs .NET 8 SDK if missing, builds, tests, publishes, and launches CrosopideBlockerSetup.exe as Administrator.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "============================================================" -ForegroundColor Red
Write-Host "  CROSOPIDE BLOCKER — Easy Install" -ForegroundColor White
Write-Host "  Crosopide Technologies • Developed by Sreejunath" -ForegroundColor Red
Write-Host "============================================================" -ForegroundColor Red
Write-Host ""

# 1. Ensure .NET 8 SDK is available
$dotnet = "$env:LOCALAPPDATA\Microsoft\dotnet\dotnet.exe"
if (-not (Test-Path $dotnet)) {
    $cmd = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($cmd) {
        $dotnet = $cmd.Source
    } else {
        Write-Host "[1/3] Installing .NET 8 SDK locally (no admin needed)..." -ForegroundColor Cyan
        $installDir = "$env:LOCALAPPDATA\Microsoft\dotnet"
        $script = "$env:TEMP\dotnet-install.ps1"
        Invoke-WebRequest -Uri "https://dot.net/v1/dotnet-install.ps1" -OutFile $script -UseBasicParsing
        & powershell -NoProfile -ExecutionPolicy Bypass -File $script -Channel 8.0 -InstallDir $installDir
        $dotnet = "$installDir\dotnet.exe"
    }
}

# 2. Build, test, and publish release package
Write-Host "[2/3] Building and packaging Crosopide Blocker..." -ForegroundColor Cyan
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "build-release.ps1")
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}

# 3. Launch Installer with Administrator privileges (UAC)
$setupExe = Join-Path $root "dist\CrosopideBlockerSetup.exe"
if (-not (Test-Path $setupExe)) {
    throw "Setup executable not found at $setupExe"
}

Write-Host "[3/3] Launching CrosopideBlockerSetup.exe as Administrator..." -ForegroundColor Green
Start-Process -FilePath $setupExe -Verb RunAs -Wait
Write-Host "Done! Launch 'Crosopide Blocker' from the Start Menu (Initial password: Admin*26)." -ForegroundColor Green
