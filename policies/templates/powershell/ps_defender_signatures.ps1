# defender_signatures
# Template: ps_defender_signatures
try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    Write-Output "antivirus_signature_age_days: $($s.AntivirusSignatureAge)"
    Write-Output "antivirus_signature_last_updated: $($s.AntivirusSignatureLastUpdated)"
} catch {
    Write-Output "antivirus_signature_age_days: 9999"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
