# Remediation: enable Microsoft Defender real-time protection (requires admin)
# Template: ps_remediate_defender
try {
    Start-Service -Name WinDefend -ErrorAction SilentlyContinue
    Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
    $s = Get-MpComputerStatus
    Write-Output "AntivirusEnabled: $($s.AntivirusEnabled)"
    Write-Output "RealTimeProtectionEnabled: $($s.RealTimeProtectionEnabled)"
    Write-Output "AMServiceEnabled: $($s.AMServiceEnabled)"
    if (-not $s.RealTimeProtectionEnabled) {
        Write-Output "ERROR: real-time protection still disabled (tamper protection may block scripted changes)"
        exit 1
    }
    Write-Output "Defender remediation applied"
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
exit 0
