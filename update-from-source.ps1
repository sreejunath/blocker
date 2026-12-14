<#
.SYNOPSIS
    One-step Updater for Crosopide Blocker on an already-installed Windows 10/11 device.
    Pulls latest code from GitHub, closes any open GUI window, rebuilds, and updates the installed service
    while preserving your existing password, settings, and platform selections.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "============================================================" -ForegroundColor Red
Write-Host "  CROSOPIDE BLOCKER — Update Existing Installation" -ForegroundColor White
Write-Host "  Crosopide Technologies • Developed by Sreejunath" -ForegroundColor Red
Write-Host "============================================================" -ForegroundColor Red
Write-Host ""

# 1. Pull latest changes if inside a git repo
if (Test-Path (Join-Path $root ".git")) {
    Write-Host "[1/4] Pulling latest updates from GitHub..." -ForegroundColor Cyan
    git -C $root pull origin main
} else {
    Write-Host "[1/4] Skipping git pull (not a git clone)..." -ForegroundColor Yellow
}

# 2. Close open GUI window if running so publish doesn't hit file locks
Write-Host "[2/4] Closing any open CrosopideBlocker.GUI window..." -ForegroundColor Cyan
Get-Process -Name "CrosopideBlocker.GUI" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

# 3. Build, test, and publish updated release package
Write-Host "[3/4] Building and packaging latest Crosopide Blocker..." -ForegroundColor Cyan
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "build-release.ps1")
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}

# 4. Launch Installer as Administrator (preserves existing database & settings)
$setupExe = Join-Path $root "dist\CrosopideBlockerSetup.exe"
Write-Host "[4/4] Launching CrosopideBlockerSetup.exe as Administrator..." -ForegroundColor Green
Start-Process -FilePath $setupExe -Verb RunAs -Wait
Write-Host "Update complete! Your password and platform selections were preserved." -ForegroundColor Green
