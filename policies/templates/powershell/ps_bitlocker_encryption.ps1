# bitlocker_encryption
# Template: ps_bitlocker_encryption
try {
    $sys = $env:SystemDrive
    $v = Get-BitLockerVolume -MountPoint $sys -ErrorAction Stop
    Write-Output "mount_point: $($v.MountPoint)"
    Write-Output "protection_status: $($v.ProtectionStatus)"
    Write-Output "encryption_percentage: $($v.EncryptionPercentage)"
    $enc = ($v.ProtectionStatus -eq 'On' -or $v.ProtectionStatus -eq 1)
    Write-Output "system_drive_encrypted: $enc"
} catch {
    Write-Output "system_drive_encrypted: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
