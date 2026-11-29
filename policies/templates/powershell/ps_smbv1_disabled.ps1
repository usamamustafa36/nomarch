# smbv1_disabled
# Template: ps_smbv1_disabled
try {
    $cfg = Get-SmbServerConfiguration -ErrorAction Stop
    Write-Output "smb1_enabled: $($cfg.EnableSMB1Protocol)"
    Write-Output "smbv1_disabled: $(-not $cfg.EnableSMB1Protocol)"
} catch {
    Write-Output "smbv1_disabled: unknown"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
