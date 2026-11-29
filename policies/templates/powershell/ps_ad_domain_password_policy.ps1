# AD default domain password policy check
# Template: ps_ad_domain_password_policy
try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $p = Get-ADDefaultDomainPasswordPolicy
    Write-Output "MinPasswordLength: $($p.MinPasswordLength)"
    Write-Output "PasswordComplexityEnabled: $($p.ComplexityEnabled)"
    Write-Output "MaxPasswordAgeDays: $($p.MaxPasswordAge.Days)"
    Write-Output "PasswordHistoryCount: $($p.PasswordHistoryCount)"
    Write-Output "LockoutThreshold: $($p.LockoutThreshold)"
    Write-Output "ReversibleEncryptionEnabled: $($p.ReversibleEncryptionEnabled)"
} catch {
    Write-Output "ERROR: ActiveDirectory module or domain unavailable — $($_.Exception.Message)"
    Write-Output "Hint: run on a domain-joined machine with RSAT ActiveDirectory module"
    exit 1
}
exit 0
