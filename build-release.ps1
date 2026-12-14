$ErrorActionPreference = "Stop"
$dotnet = "$env:LOCALAPPDATA\Microsoft\dotnet\dotnet.exe"
if (-not (Test-Path $dotnet)) { $dotnet = "dotnet" }

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$dist = Join-Path $root "dist"
$payload = Join-Path $dist "payload"

if (Test-Path $dist) { Remove-Item -Recurse -Force $dist -ErrorAction SilentlyContinue }
New-Item -ItemType Directory -Force -Path $payload | Out-Null

function Invoke-DotNet {
    param([string[]]$DotNetArgs)
    & $dotnet @DotNetArgs
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet $($DotNetArgs -join ' ') failed with exit code $LASTEXITCODE"
    }
}

Write-Host "1. Building solution..." -ForegroundColor Cyan
Invoke-DotNet @("build", (Join-Path $root "CrosopideBlocker.sln"), "-c", "Release")

Write-Host "2. Running unit & integration tests..." -ForegroundColor Cyan
Invoke-DotNet @("test", (Join-Path $root "tests\CrosopideBlocker.Tests\CrosopideBlocker.Tests.csproj"), "-c", "Release", "--no-build")

Write-Host "3. Publishing Service, GUI, and Uninstaller (self-contained win-x64) to dist\payload..." -ForegroundColor Cyan
Invoke-DotNet @("publish", (Join-Path $root "src\CrosopideBlocker.Service\CrosopideBlocker.Service.csproj"), "-c", "Release", "-r", "win-x64", "--self-contained", "true", "-o", $payload)
Invoke-DotNet @("publish", (Join-Path $root "src\CrosopideBlocker.GUI\CrosopideBlocker.GUI.csproj"), "-c", "Release", "-r", "win-x64", "--self-contained", "true", "-o", $payload)
Invoke-DotNet @("publish", (Join-Path $root "src\CrosopideBlocker.Uninstaller\CrosopideBlocker.Uninstaller.csproj"), "-c", "Release", "-r", "win-x64", "--self-contained", "true", "-o", $payload)

Write-Host "4. Publishing Installer (self-contained win-x64) to dist\..." -ForegroundColor Cyan
Invoke-DotNet @("publish", (Join-Path $root "src\CrosopideBlocker.Installer\CrosopideBlocker.Installer.csproj"), "-c", "Release", "-r", "win-x64", "--self-contained", "true", "-o", $dist)

Write-Host "Release package ready in: $dist" -ForegroundColor Green
