# Remediation: enforce password policy settings (requires admin)
# Template: ps_remediate_password_policy
net accounts /minpwlen:14 /maxpwage:90 2>&1
Write-Output "Password policy remediation applied"
exit $LASTEXITCODE
