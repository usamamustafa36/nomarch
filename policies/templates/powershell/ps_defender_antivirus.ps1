# defender_antivirus
# Template: ps_defender_antivirus
try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    Write-Output "antivirus_enabled: $($s.AntivirusEnabled)"
    Write-Output "am_service_enabled: $($s.AMServiceEnabled)"
    Write-Output "antispyware_enabled: $($s.AntispywareEnabled)"
} catch {
    Write-Output "antivirus_enabled: False"
    Write-Output "am_service_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
