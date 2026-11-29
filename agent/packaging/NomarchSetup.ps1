# NOMARCH Compliance Agent — Setup wizard (source for NomarchAgentSetup.exe).
#
# Compiled to an admin-manifested .exe with ps2exe:
#   Install-Module ps2exe -Scope CurrentUser -Force
#   Invoke-ps2exe -inputFile NomarchSetup.ps1 -outputFile NomarchAgentSetup.exe `
#     -requireAdmin -title "NOMARCH Agent Setup" -product "NOMARCH Agent" -version 1.0.0
#   # then copy NomarchAgentSetup.exe to backend/app/assets/ so /v1/NomarchAgentSetup.exe serves it.
#
# The server URL is baked per deployment; rebuild if the server address changes.
# The token is prompted at run time, so one EXE works for any org on this server.
$ErrorActionPreference = 'Stop'
$Server = 'http://localhost:8000'
Write-Host ''
Write-Host '  ==============================================' -ForegroundColor Cyan
Write-Host '     NOMARCH Compliance Agent  -  Setup' -ForegroundColor Cyan
Write-Host '  ==============================================' -ForegroundColor Cyan
Write-Host ''
Write-Host "  Server: $Server"
Write-Host ''
$token = Read-Host '  Paste your enrollment token'
if (-not $token) { Read-Host '  No token entered. Press Enter to close'; exit }
Write-Host ''
Write-Host '  Installing... this can take a minute.' -ForegroundColor Yellow
try {
  Invoke-RestMethod "$Server/v1/install.ps1?token=$token" | Invoke-Expression
  Write-Host ''
  Write-Host '  Success. This PC will appear in your NOMARCH dashboard shortly.' -ForegroundColor Green
} catch {
  Write-Host ''
  Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ''
Read-Host '  Press Enter to close'
