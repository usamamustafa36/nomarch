# Microsoft Defender Antivirus status check
# Template: ps_defender_antivirus_status
try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    Write-Output "AntivirusEnabled: $($s.AntivirusEnabled)"
    Write-Output "RealTimeProtectionEnabled: $($s.RealTimeProtectionEnabled)"
    Write-Output "AMServiceEnabled: $($s.AMServiceEnabled)"
    Write-Output "AntispywareEnabled: $($s.AntispywareEnabled)"
    Write-Output "IoavProtectionEnabled: $($s.IoavProtectionEnabled)"
    Write-Output "TamperProtectionEnabled: $($s.IsTamperProtected)"
    Write-Output "AntivirusSignatureLastUpdated: $($s.AntivirusSignatureLastUpdated)"
    Write-Output "AntivirusSignatureAge: $($s.AntivirusSignatureAge)"
    Write-Output "AMProductVersion: $($s.AMProductVersion)"
    if ($s.AntivirusEnabled -and $s.RealTimeProtectionEnabled) {
        Write-Output "Status: Microsoft Defender is active (compliant)"
    } else {
        Write-Output "Status: Microsoft Defender is NOT fully enabled (non-compliant)"
    }
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    Write-Output "Hint: requires Windows with Microsoft Defender installed"
    exit 1
}
exit 0
