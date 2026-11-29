# defender_tamper
# Template: ps_defender_tamper
try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    Write-Output "tamper_protection_enabled: $($s.IsTamperProtected)"
} catch {
    Write-Output "tamper_protection_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
