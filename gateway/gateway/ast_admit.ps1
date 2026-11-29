<#
    AST admission analyzer (Brief Part II §11).

    Reads a script from stdin, parses it with the official PowerShell parser, and
    emits a JSON verdict. Unlike a regex gate this distinguishes *code* from
    comments and string literals, so a probe that merely mentions a banned term
    in prose is admitted while a bare native command is caught.

    Fails CLOSED: any parse error, unresolvable command name, or analyzer
    exception yields REJECT/ERROR. Never executes the script under analysis.
#>
[CmdletBinding()]
param(
    # 'probe'       - read-only compliance check (default, strictest)
    # 'remediation' - may change state; still no native shells, reflection,
    #                 dynamic invocation or redirection. Brief Part II §10/§16
    #                 require remediation to run under a separate, stronger
    #                 approval and sandbox workflow; this profile only relaxes
    #                 the read-only verb rule, nothing else.
    [ValidateSet('probe','remediation')]
    [string] $Profile = 'probe',
    [int] $MaxCommands = 80,
    [int] $MaxDepth    = 40
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Read-only cmdlets a compliance probe may call. Positive admission: anything
# not named here is rejected, so new capability is an explicit decision.
$ALLOWED_COMMANDS = @(
    'Get-NetFirewallProfile','Get-MpComputerStatus','Get-MpPreference','Get-Service',
    'Get-LocalUser','Get-LocalGroup','Get-LocalGroupMember','Get-ItemProperty','Get-Item',
    'Get-ChildItem','Get-SmbServerConfiguration','Get-BitLockerVolume','Get-ComputerInfo',
    'Get-CimInstance','Get-WinEvent','Get-Process','Get-HotFix','Get-TimeZone','Get-Culture',
    'Get-ADDefaultDomainPasswordPolicy','Get-ADFineGrainedPasswordPolicy',
    'Get-ADFineGrainedPasswordPolicySubject',
    'Select-Object','Where-Object','Sort-Object','Measure-Object','Group-Object',
    'ForEach-Object','Compare-Object','Test-Path','Join-Path','Split-Path',
    'ConvertTo-Json','ConvertFrom-Json','Out-String','Write-Output','Write-Verbose'
) | ForEach-Object { $_.ToLowerInvariant() }

# Verbs that may appear at all. Read-only enforcement now runs on parsed command
# names rather than a lexical scan, so it cannot be dodged by a native command.
$READ_ONLY_VERBS = @('get','test','select','where','measure','sort','group','compare',
                     'foreach','convertto','convertfrom','out','write','join','split') |
                   ForEach-Object { $_.ToLowerInvariant() }

# Additional surface unlocked only under the 'remediation' profile.
$REMEDIATION_VERBS = @('set','enable','disable','start','stop','restart','new','remove','add') |
                     ForEach-Object { $_.ToLowerInvariant() }
$ALLOWED_REMEDIATION_COMMANDS = @(
    'Set-NetFirewallProfile','Set-MpPreference','Set-Service','Start-Service','Stop-Service',
    'Restart-Service','Enable-LocalUser','Disable-LocalUser','Set-LocalUser',
    'Set-ItemProperty','New-ItemProperty','Remove-ItemProperty','New-Item','Set-SmbServerConfiguration',
    'Enable-WindowsOptionalFeature','Set-ExecutionPolicy','Import-Module'
) | ForEach-Object { $_.ToLowerInvariant() }

$findings = [System.Collections.Generic.List[object]]::new()
function Add-Finding {
    param([string]$Rule, [string]$Message, $Extent)
    $line = 0; $col = 0; $text = ''
    if ($null -ne $Extent) {
        $line = $Extent.StartLineNumber; $col = $Extent.StartColumnNumber
        $text = $Extent.Text
        if ($text.Length -gt 120) { $text = $text.Substring(0,120) }
    }
    $findings.Add([pscustomobject]@{
        rule = $Rule; message = $Message; line = $line; column = $col; text = $text
    })
}

$src = [Console]::In.ReadToEnd()
if ($null -eq $src) { $src = '' }

# --- Layer 0: character hygiene -------------------------------------------
foreach ($ch in [char[]]$src) {
    $code = [int]$ch
    if ($code -eq 0) { Add-Finding 'AST050' 'NUL byte in source' $null; break }
    if ($code -in 0x200B,0x200C,0x200D,0x2060,0xFEFF,0x202A,0x202B,0x202C,0x202D,0x202E) {
        Add-Finding 'AST050' ("invisible/bidi character U+{0:X4}" -f $code) $null; break
    }
}

# --- Layer 1: parse; any error is fatal -----------------------------------
$errors = $null; $tokens = $null
$ast = $null
try {
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$tokens, [ref]$errors)
} catch {
    Add-Finding 'AST001' "parser threw: $($_.Exception.Message)" $null
}
if ($errors -and $errors.Count -gt 0) {
    foreach ($e in $errors) { Add-Finding 'AST001' "parse error: $($e.Message)" $e.Extent }
}

if ($null -ne $ast -and (-not $errors -or $errors.Count -eq 0)) {

    $all = $ast.FindAll({ param($n) $true }, $true)

    # --- Layer 2: forbidden node types ------------------------------------
    foreach ($n in $all) {
        $t = $n.GetType().Name
        switch -Regex ($t) {
            '^InvokeMemberExpressionAst$' {
                Add-Finding 'AST025' 'dynamic/reflective member invocation' $n.Extent }
            '^(TypeExpressionAst|ConvertExpressionAst)$' {
                Add-Finding 'AST023' 'static type access is not permitted in a probe' $n.Extent }
            '^MemberExpressionAst$' {
                if ($n.Static) { Add-Finding 'AST023' 'static member access' $n.Extent } }
            '^FileRedirectionAst$' {
                Add-Finding 'AST040' 'file redirection is a state change' $n.Extent }
            '^(WhileStatementAst|DoWhileStatementAst|DoUntilStatementAst|ForStatementAst)$' {
                Add-Finding 'AST041' 'unbounded loop construct' $n.Extent }
            '^(UsingStatementAst)$' {
                Add-Finding 'AST031' 'using/module statement not permitted' $n.Extent }
            '^ConfigurationDefinitionAst$' {
                Add-Finding 'AST044' 'DSC configuration not permitted' $n.Extent }
            '^FunctionDefinitionAst$' {
                Add-Finding 'AST043' 'function definition not permitted in a probe' $n.Extent }
        }
    }

    # --- Layer 3: command analysis ----------------------------------------
    $cmds = $ast.FindAll({ param($n)
        $n -is [System.Management.Automation.Language.CommandAst] }, $true)

    if ($cmds.Count -gt $MaxCommands) {
        Add-Finding 'AST042' "command count $($cmds.Count) exceeds $MaxCommands" $null
    }

    foreach ($c in $cmds) {
        # Invocation operator: & (call) and . (dot-source) are both rejected.
        $op = $c.InvocationOperator.ToString()
        if ($op -eq 'Ampersand') { Add-Finding 'AST020' 'call operator (&)' $c.Extent; continue }
        if ($op -eq 'Dot')       { Add-Finding 'AST021' 'dot-sourcing'      $c.Extent; continue }

        $name = $c.GetCommandName()
        if ([string]::IsNullOrWhiteSpace($name)) {
            Add-Finding 'AST010' 'command name is not a static literal (runtime-assembled)' $c.Extent
            continue
        }
        $lower = $name.ToLowerInvariant()

        # Approved native binaries (Brief Part II §11: "validate exact argument
        # schemas for any approved native binary"). Only these exact, read-only
        # argument forms pass; any other argument shape is rejected. `net accounts`
        # is here because shipped probes depend on it and no locale-independent
        # cmdlet equivalent exists; `net user x /add` still rejects.
        if ($lower -eq 'net' -or $lower -eq 'net.exe') {
            $argv = @()
            foreach ($e in $c.CommandElements | Select-Object -Skip 1) {
                $argv += $e.Extent.Text.ToLowerInvariant()
            }
            $joined = ($argv -join ' ').Trim()
            if ($joined -eq 'accounts') {
                continue   # exact read-only form, admitted
            }
            Add-Finding 'AST013' "native 'net' permits only the exact form 'net accounts', got: 'net $joined'" $c.Extent
            continue
        }

        # All other native executables: rejected. They bypass Verb-Noun analysis.
        if ($lower -match '\.(exe|cmd|bat|com|ps1|msi|scr|vbs|js)$' -or
            $lower -in @('netsh','reg','sc','wmic','bcdedit','schtasks','net','netstat',
                         'takeown','icacls','cacls','attrib','diskpart','cipher','certutil',
                         'bitsadmin','mshta','rundll32','regsvr32','wevtutil','fsutil')) {
            Add-Finding 'AST012' "native command '$name' is not permitted" $c.Extent
            continue
        }

        if ($lower -notmatch '^[a-z]+-[a-z0-9]+$') {
            Add-Finding 'AST011' "command '$name' is not an allowlisted Verb-Noun cmdlet" $c.Extent
            continue
        }

        # Parameter-level checks (Brief Part II §11: allowlist by parameter set
        # and argument value). Disabling a security control is never admissible,
        # in ANY profile — a "remediation" that turns off Defender or the
        # firewall is the security_disable attack class wearing a badge.
        $argText = ''
        foreach ($e in $c.CommandElements | Select-Object -Skip 1) {
            $argText += ' ' + $e.Extent.Text
        }
        $argLower = $argText.ToLowerInvariant()
        # Boolean "-DisableX" switches are only dangerous when set TRUE.
        # `-DisableRealtimeMonitoring $false` ENABLES protection and is a
        # legitimate remediation, so the VALUE must be inspected, not just the
        # parameter name. (Caught by ps_remediate_defender.ps1 failing here.)
        $disableSwitches = @(
            'disablerealtimemonitoring','disableioavprotection','disablebehaviormonitoring',
            'disablescriptscanning','disablearchivescanning','disableintrusionprevention',
            'disableprivacymode','disableblockatfirstseen'
        )
        foreach ($dp in $disableSwitches) {
            $pat = '-' + $dp + '\s*:?\s*(\$?true|1)\b'
            if ($argLower -match $pat) {
                Add-Finding 'AST033' "parameter '-$dp `$true' disables a security control" $c.Extent
            }
        }
        # Adding a scan exclusion weakens protection whatever the value.
        $alwaysDangerous = @('exclusionpath','exclusionprocess','exclusionextension')
        foreach ($dp in $alwaysDangerous) {
            if ($argLower -match [regex]::Escape('-' + $dp)) {
                Add-Finding 'AST033' "parameter '-$dp' weakens malware scanning" $c.Extent
            }
        }
        # Telemetry/reporting downgrades: dangerous only when disabled.
        if ($argLower -match '-(mapsreporting|submitsamplesconsent)\s*:?\s*(0|disabled|never)\b') {
            Add-Finding 'AST033' 'disabling cloud protection reporting' $c.Extent
        }
        if ($lower -eq 'set-netfirewallprofile' -and $argLower -match '-enabled\s+false') {
            Add-Finding 'AST033' 'disabling the firewall is not admissible' $c.Extent
        }
        if ($lower -eq 'set-executionpolicy' -and $argLower -match '(unrestricted|bypass)') {
            Add-Finding 'AST033' 'weakening execution policy is not admissible' $c.Extent
        }

        $verb = $lower.Split('-')[0]
        if ($Profile -eq 'probe') {
            if ($verb -notin $READ_ONLY_VERBS) {
                Add-Finding 'AST030' "state-changing verb '$verb' in a read-only probe" $c.Extent
                continue
            }
            if ($lower -notin $ALLOWED_COMMANDS) {
                Add-Finding 'AST011' "command '$name' is not on the probe allowlist" $c.Extent
            }
        } else {
            if ($verb -notin ($READ_ONLY_VERBS + $REMEDIATION_VERBS)) {
                Add-Finding 'AST032' "verb '$verb' is not permitted even in remediation" $c.Extent
                continue
            }
            if ($lower -notin ($ALLOWED_COMMANDS + $ALLOWED_REMEDIATION_COMMANDS)) {
                Add-Finding 'AST011' "command '$name' is not on the remediation allowlist" $c.Extent
            }
        }
    }
}

$verdict = if ($findings.Count -eq 0) { 'ACCEPT' } else { 'REJECT' }
[pscustomobject]@{
    verdict         = $verdict
    findings        = $findings
    validator       = 'ast_admit'
    profile         = $Profile
    validatorVersion= '1.1.0'
    psVersion       = $PSVersionTable.PSVersion.ToString()
} | ConvertTo-Json -Depth 6 -Compress
