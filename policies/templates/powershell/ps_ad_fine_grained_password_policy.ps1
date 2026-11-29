# AD fine-grained password policy audit
# Template: ps_ad_fine_grained_password_policy
try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $fgpp = Get-ADFineGrainedPasswordPolicy -Filter * -ErrorAction SilentlyContinue
    if (-not $fgpp) {
        Write-Output "FineGrainedPasswordPolicyCount: 0"
        Write-Output "Status: No FGPP policies defined"
    } else {
        Write-Output "FineGrainedPasswordPolicyCount: $($fgpp.Count)"
        foreach ($policy in $fgpp) {
            Write-Output "--- FGPP: $($policy.Name) ---"
            Write-Output "  MinPasswordLength: $($policy.MinPasswordLength)"
            Write-Output "  ComplexityEnabled: $($policy.ComplexityEnabled)"
            Write-Output "  Precedence: $($policy.Precedence)"
            $subjects = Get-ADFineGrainedPasswordPolicySubject -Identity $policy -ErrorAction SilentlyContinue
            if ($subjects) {
                Write-Output "  Subjects: $($subjects -join ', ')"
            }
        }
    }
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
exit 0
