#Requires -Version 5.1
<#
.SYNOPSIS
  Build ComplianceAgent.exe on Windows.

  Usage:
    cd C:\Users\User\Desktop\win-complience\agent
    .\packaging\build.ps1
#>

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "=== Compliance Agent Windows Build ===" -ForegroundColor Cyan
Write-Host "Agent root: $Root"

$EntryShim  = Join-Path $Root "main.py"
$EntryPkg   = Join-Path $Root "agent\main.py"
$EntryScript = if (Test-Path $EntryPkg) { $EntryPkg } elseif (Test-Path $EntryShim) { $EntryShim } else {
    throw "No entry script found. Need agent\main.py or main.py under $Root"
}
Write-Host "Entry script: $EntryScript"

$SharedDir = Join-Path (Split-Path $Root -Parent) "shared"
if (-not (Test-Path (Join-Path $SharedDir "pyproject.toml"))) {
    throw "Missing shared package at $SharedDir"
}

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3.10+ required from https://python.org"
}

if (-not (Test-Path ".venv")) {
    python -m venv .venv
}
& .\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install -e "$SharedDir"
pip install -e .
pip install pyinstaller

Write-Host "Building EXE..." -ForegroundColor Yellow
pyinstaller packaging\agent.spec --distpath dist --workpath build --noconfirm
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed (exit $LASTEXITCODE)"
}

$OutDir = Join-Path $Root "dist\ComplianceAgent"
if (-not (Test-Path $OutDir)) {
    throw "Build output missing: $OutDir"
}

# Deliberately NOT copying agent.json.example -> agent.json here. Presence of
# agent.json is what tells the EXE it's already configured; shipping one with
# a baked-in dev IP would silently point every fresh install at this dev
# machine instead of showing the server-address setup dialog on first run.
$ConfigExample = Join-Path $Root "agent.json.example"
$ExampleDest = Join-Path $OutDir "agent.json.example"
if (Test-Path $ConfigExample) {
    Copy-Item $ConfigExample $ExampleDest -Force
}

$ExePath = Join-Path $OutDir "ComplianceAgent.exe"
$StartMenu = [Environment]::GetFolderPath("Programs")
$AppFolder = Join-Path $StartMenu "Compliance Agent"
New-Item -ItemType Directory -Force -Path $AppFolder | Out-Null

$Shell = New-Object -ComObject WScript.Shell

$RunShortcut = $Shell.CreateShortcut((Join-Path $AppFolder "Compliance Agent.lnk"))
$RunShortcut.TargetPath = $ExePath
$RunShortcut.Arguments = "--once -v"
$RunShortcut.WorkingDirectory = $OutDir
$RunShortcut.Description = "Run a compliance check now"
$RunShortcut.Save()

$ConfigureShortcut = $Shell.CreateShortcut((Join-Path $AppFolder "Configure Compliance Agent.lnk"))
$ConfigureShortcut.TargetPath = $ExePath
$ConfigureShortcut.Arguments = "--configure"
$ConfigureShortcut.WorkingDirectory = $OutDir
$ConfigureShortcut.Description = "Set or change the compliance server address"
$ConfigureShortcut.Save()

Write-Host ""
Write-Host "BUILD OK" -ForegroundColor Green
Write-Host "Output:      $OutDir"
Write-Host "Run once:    $ExePath --once -v"
Write-Host "Reconfigure: $ExePath --configure"
Write-Host "Start Menu:  $AppFolder"
Write-Host ""
Write-Host "First launch on a new machine will prompt for the server address" -ForegroundColor Yellow
Write-Host "automatically. To point an already-configured agent at a new" -ForegroundColor Yellow
Write-Host "server/VPS later, use the 'Configure Compliance Agent' shortcut" -ForegroundColor Yellow
Write-Host "and restart the Compliance Agent service." -ForegroundColor Yellow
