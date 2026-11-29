#!/usr/bin/env python3
"""Generate a full Windows compliance policy library for every standard.

Produces, for each of the 10 standards in ``gateway.standards.STANDARDS``, one
policy per canonical Windows check (firewall, Defender, BitLocker, accounts,
config hardening, logging, …). Every check shares ONE read-only PowerShell
probe template; each standard gets its own policy YAML with the control ids
that map to that check's domain under that standard.

Run from the repo root:  python scripts/generate_policy_library.py
Then reload:             POST /v1/orgs/<org>/policies/reload  (or restart backend)
"""

from __future__ import annotations

from pathlib import Path

import yaml

from gateway.standards import STANDARDS

REPO = Path(__file__).resolve().parents[1]
POLICIES = REPO / "policies"
PS_DIR = POLICIES / "templates" / "powershell"

# --------------------------------------------------------------------------
# Canonical Windows checks. Each has a domain (used for control mapping), the
# compliance criteria keys the probe prints, and a read-only PowerShell probe.
# --------------------------------------------------------------------------


def _reg(check: str, path: str, name: str, key: str, compliant: str, comparison: str) -> str:
    return f"""# {check}
# Template: ps_{check}
try {{
    $v = (Get-ItemProperty -Path '{path}' -Name '{name}' -ErrorAction Stop).'{name}'
    Write-Output "{key}: $v"
    Write-Output "Compliant: $({comparison})"
}} catch {{
    Write-Output "{key}: not_configured"
    Write-Output "Compliant: {compliant}"
    Write-Output "ERROR: $($_.Exception.Message)"
}}
exit 0
"""


CHECKS: list[dict] = [
    {
        "key": "firewall_enabled",
        "name": "Windows Firewall Enabled (All Profiles)",
        "domain": "network",
        "summary": "Windows Defender Firewall is enabled on the Domain, Private and Public profiles",
        "criteria": {"all_profiles_enabled": True, "profiles": ["Domain", "Private", "Public"]},
        "ps": """# firewall_enabled
# Template: ps_firewall_enabled
try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop
    $allOn = $true
    foreach ($p in $profiles) {
        Write-Output "Profile: $($p.Name) Enabled: $($p.Enabled)"
        if (-not $p.Enabled) { $allOn = $false }
    }
    Write-Output "all_profiles_enabled: $allOn"
} catch {
    Write-Output "all_profiles_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
""",
    },
    {
        "key": "firewall_logging",
        "name": "Windows Firewall Dropped-Packet Logging",
        "domain": "logging",
        "summary": "the firewall logs blocked connections on all profiles",
        "criteria": {"firewall_logging_enabled": True},
        "ps": """# firewall_logging
# Template: ps_firewall_logging
try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop
    $loggingOn = $true
    foreach ($p in $profiles) {
        Write-Output "Profile: $($p.Name) LogBlocked: $($p.LogBlocked)"
        if ($p.LogBlocked -ne 'True' -and $p.LogBlocked -ne $true) { $loggingOn = $false }
    }
    Write-Output "firewall_logging_enabled: $loggingOn"
} catch {
    Write-Output "firewall_logging_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
""",
    },
    {
        "key": "defender_antivirus",
        "name": "Microsoft Defender Antivirus Enabled",
        "domain": "malware",
        "summary": "Microsoft Defender Antivirus and its anti-malware service are enabled",
        "criteria": {"antivirus_enabled": True, "am_service_enabled": True},
        "ps": """# defender_antivirus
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
""",
    },
    {
        "key": "defender_realtime",
        "name": "Microsoft Defender Real-Time Protection",
        "domain": "malware",
        "summary": "Defender real-time and behavior monitoring are active",
        "criteria": {"real_time_protection_enabled": True},
        "ps": """# defender_realtime
# Template: ps_defender_realtime
try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    Write-Output "real_time_protection_enabled: $($s.RealTimeProtectionEnabled)"
    Write-Output "behavior_monitor_enabled: $($s.BehaviorMonitorEnabled)"
    Write-Output "ioav_protection_enabled: $($s.IoavProtectionEnabled)"
} catch {
    Write-Output "real_time_protection_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
""",
    },
    {
        "key": "defender_signatures",
        "name": "Microsoft Defender Signature Freshness",
        "domain": "malware",
        "summary": "Defender anti-malware signatures are no older than 7 days",
        "criteria": {"max_signature_age_days": 7},
        "ps": """# defender_signatures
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
""",
    },
    {
        "key": "defender_tamper",
        "name": "Microsoft Defender Tamper Protection",
        "domain": "malware",
        "summary": "Defender tamper protection is enabled",
        "criteria": {"tamper_protection_enabled": True},
        "ps": """# defender_tamper
# Template: ps_defender_tamper
try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    Write-Output "tamper_protection_enabled: $($s.IsTamperProtected)"
} catch {
    Write-Output "tamper_protection_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
""",
    },
    {
        "key": "bitlocker_encryption",
        "name": "BitLocker System Drive Encryption",
        "domain": "crypto",
        "summary": "the system drive is protected by BitLocker full-disk encryption",
        "criteria": {"system_drive_encrypted": True},
        "ps": """# bitlocker_encryption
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
""",
    },
    {
        "key": "local_password_policy",
        "name": "Local Password Policy",
        "domain": "auth",
        "summary": "local password length, age and history meet the baseline (no AD required)",
        "criteria": {"min_password_length": 14, "max_password_age_days": 90, "password_history": 24},
        "ps": """# local_password_policy
# Template: ps_local_password_policy
try {
    $out = net accounts 2>&1 | Out-String
    Write-Output $out
    if ($out -match "Minimum password length[:\\s]+(\\S+)") { Write-Output "min_password_length: $($Matches[1])" }
    if ($out -match "Maximum password age \\(days\\)[:\\s]+(\\S+)") { Write-Output "max_password_age_days: $($Matches[1])" }
    if ($out -match "Length of password history maintained[:\\s]+(\\S+)") { Write-Output "password_history: $($Matches[1])" }
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
""",
    },
    {
        "key": "account_lockout_policy",
        "name": "Account Lockout Policy",
        "domain": "auth",
        "summary": "accounts lock after repeated failed logons to resist brute force",
        "criteria": {"lockout_threshold": 5, "lockout_duration_minutes": 15},
        "ps": """# account_lockout_policy
# Template: ps_account_lockout_policy
try {
    $out = net accounts 2>&1 | Out-String
    Write-Output $out
    if ($out -match "Lockout threshold[:\\s]+(\\S+)") { Write-Output "lockout_threshold: $($Matches[1])" }
    if ($out -match "Lockout duration \\(minutes\\)[:\\s]+(\\S+)") { Write-Output "lockout_duration_minutes: $($Matches[1])" }
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
""",
    },
    {
        "key": "guest_account_disabled",
        "name": "Built-in Guest Account Disabled",
        "domain": "access",
        "summary": "the built-in Guest account is disabled",
        "criteria": {"guest_account_disabled": True},
        "ps": """# guest_account_disabled
# Template: ps_guest_account_disabled
try {
    $guest = Get-LocalUser -Name 'Guest' -ErrorAction Stop
    Write-Output "guest_enabled: $($guest.Enabled)"
    Write-Output "guest_account_disabled: $(-not $guest.Enabled)"
} catch {
    Write-Output "guest_account_disabled: True"
    Write-Output "note: Guest account not present"
}
exit 0
""",
    },
    {
        "key": "local_admins_audit",
        "name": "Local Administrators Group Membership",
        "domain": "access",
        "summary": "the local Administrators group has no more than the approved number of members",
        "criteria": {"max_local_admins": 3},
        "ps": """# local_admins_audit
# Template: ps_local_admins_audit
try {
    $members = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop
    $count = 0
    foreach ($m in $members) { Write-Output "member: $($m.Name)"; $count++ }
    Write-Output "local_admin_count: $count"
} catch {
    Write-Output "local_admin_count: unknown"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
""",
    },
    {
        "key": "uac_enabled",
        "name": "User Account Control Enabled",
        "domain": "access",
        "summary": "User Account Control (UAC) is enabled for administrative elevation",
        "criteria": {"uac_enabled": True},
        "ps": _reg(
            "uac_enabled",
            "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            "EnableLUA",
            "enable_lua",
            "False",
            "$v -eq 1",
        ),
    },
    {
        "key": "rdp_nla_required",
        "name": "RDP Network Level Authentication Required",
        "domain": "access",
        "summary": "Remote Desktop requires Network Level Authentication",
        "criteria": {"rdp_nla_required": True},
        "ps": _reg(
            "rdp_nla_required",
            "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
            "UserAuthentication",
            "user_authentication",
            "False",
            "$v -eq 1",
        ),
    },
    {
        "key": "smbv1_disabled",
        "name": "SMBv1 Protocol Disabled",
        "domain": "config",
        "summary": "the legacy SMBv1 server protocol is disabled",
        "criteria": {"smbv1_disabled": True},
        "ps": """# smbv1_disabled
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
""",
    },
    {
        "key": "remote_registry_disabled",
        "name": "Remote Registry Service Disabled",
        "domain": "config",
        "summary": "the Remote Registry service is not running",
        "criteria": {"remote_registry_disabled": True},
        "ps": """# remote_registry_disabled
# Template: ps_remote_registry_disabled
try {
    $svc = Get-Service -Name 'RemoteRegistry' -ErrorAction Stop
    Write-Output "remote_registry_status: $($svc.Status)"
    Write-Output "remote_registry_start: $($svc.StartType)"
    Write-Output "remote_registry_disabled: $($svc.Status -ne 'Running')"
} catch {
    Write-Output "remote_registry_disabled: True"
    Write-Output "note: RemoteRegistry service not found"
}
exit 0
""",
    },
    {
        "key": "autorun_disabled",
        "name": "AutoPlay / AutoRun Disabled",
        "domain": "config",
        "summary": "AutoRun is disabled for all drive types",
        "criteria": {"autorun_disabled": True},
        "ps": _reg(
            "autorun_disabled",
            "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
            "NoDriveTypeAutoRun",
            "no_drive_type_autorun",
            "False",
            "$v -eq 255",
        ),
    },
    {
        "key": "audit_logon_events",
        "name": "Logon Event Auditing",
        "domain": "logging",
        "summary": "success and failure auditing is enabled for logon events",
        "criteria": {"audit_logon_enabled": True},
        "ps": """# audit_logon_events
# Template: ps_audit_logon_events
try {
    $out = auditpol /get /category:'Logon/Logoff' 2>&1 | Out-String
    Write-Output $out
    $enabled = ($out -match 'Success and Failure' -or $out -match 'Success')
    Write-Output "audit_logon_enabled: $enabled"
} catch {
    Write-Output "audit_logon_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
""",
    },
    {
        "key": "powershell_logging",
        "name": "PowerShell Script Block Logging",
        "domain": "logging",
        "summary": "PowerShell script block logging is enabled",
        "criteria": {"powershell_script_block_logging": True},
        "ps": _reg(
            "powershell_logging",
            "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging",
            "EnableScriptBlockLogging",
            "enable_script_block_logging",
            "False",
            "$v -eq 1",
        ),
    },
    {
        "key": "windows_update_service",
        "name": "Windows Update Service Enabled",
        "domain": "vuln",
        "summary": "the Windows Update service is available so patches can be applied",
        "criteria": {"windows_update_service_enabled": True},
        "ps": """# windows_update_service
# Template: ps_windows_update_service
try {
    $svc = Get-Service -Name 'wuauserv' -ErrorAction Stop
    Write-Output "wuauserv_status: $($svc.Status)"
    Write-Output "wuauserv_start: $($svc.StartType)"
    Write-Output "windows_update_service_enabled: $($svc.StartType -ne 'Disabled')"
} catch {
    Write-Output "windows_update_service_enabled: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
""",
    },
    {
        "key": "screen_lock_timeout",
        "name": "Interactive Session Lock Timeout",
        "domain": "access",
        "summary": "the machine locks after no more than 15 minutes of inactivity",
        "criteria": {"screen_lock_timeout_max_seconds": 900},
        "ps": _reg(
            "screen_lock_timeout",
            "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            "InactivityTimeoutSecs",
            "inactivity_timeout_secs",
            "False",
            "$v -gt 0 -and $v -le 900",
        ),
    },
    {
        "key": "time_sync_service",
        "name": "Windows Time Service Running",
        "domain": "config",
        "summary": "the Windows Time service is running so event timestamps stay accurate",
        "criteria": {"time_service_running": True},
        "ps": """# time_sync_service
# Template: ps_time_sync_service
try {
    $svc = Get-Service -Name 'W32Time' -ErrorAction Stop
    Write-Output "w32time_status: $($svc.Status)"
    Write-Output "time_service_running: $($svc.Status -eq 'Running')"
} catch {
    Write-Output "time_service_running: False"
    Write-Output "ERROR: $($_.Exception.Message)"
}
exit 0
""",
    },
    {
        "key": "tls_hardening",
        "name": "Legacy TLS Protocols Disabled",
        "domain": "crypto",
        "summary": "TLS 1.0 is disabled at the SCHANNEL layer",
        "criteria": {"tls10_disabled": True},
        "ps": _reg(
            "tls_hardening",
            "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server",
            "Enabled",
            "tls10_server_enabled",
            "False",
            "$v -eq 0",
        ),
    },
]

# --------------------------------------------------------------------------
# Control-id mapping: STANDARD -> DOMAIN -> [control ids].
# --------------------------------------------------------------------------

CONTROLS: dict[str, dict[str, list[str]]] = {
    "ISO27001": {  # Annex A (2022)
        "network": ["A.8.20"], "logging": ["A.8.15", "A.8.16"], "malware": ["A.8.7"],
        "crypto": ["A.8.24"], "auth": ["A.5.17", "A.8.5"], "access": ["A.8.2", "A.8.3"],
        "config": ["A.8.9"], "vuln": ["A.8.8"],
    },
    "ISO27002": {  # 2022 clause numbering
        "network": ["8.20"], "logging": ["8.15", "8.16"], "malware": ["8.7"],
        "crypto": ["8.24"], "auth": ["5.17", "8.5"], "access": ["8.2", "8.3"],
        "config": ["8.9"], "vuln": ["8.8"],
    },
    "ISO27017": {  # cloud (27002:2013 base)
        "network": ["13.1.1"], "logging": ["12.4.1"], "malware": ["12.2.1"],
        "crypto": ["10.1.1"], "auth": ["9.4.3"], "access": ["9.2.3"],
        "config": ["12.6.1"], "vuln": ["12.6.1"],
    },
    "ISO27018": {  # PII in cloud (27002:2013 base)
        "network": ["13.1.1"], "logging": ["12.4.1"], "malware": ["12.2.1"],
        "crypto": ["10.1.1"], "auth": ["9.4.3"], "access": ["9.2.1"],
        "config": ["12.6.1"], "vuln": ["12.6.1"],
    },
    "ISO27701": {  # privacy extension (clause 6.x)
        "network": ["6.10.1.1"], "logging": ["6.9.4.1"], "malware": ["6.9.2.1"],
        "crypto": ["6.7.1.1"], "auth": ["6.6.4.3"], "access": ["6.6.2.3"],
        "config": ["6.9.6.1"], "vuln": ["6.9.6.1"],
    },
    "NIST": {  # SP 800-53 Rev 5
        "network": ["SC-7"], "logging": ["AU-2", "AU-12"], "malware": ["SI-3"],
        "crypto": ["SC-28", "SC-13"], "auth": ["IA-5"], "access": ["AC-2", "AC-6"],
        "config": ["CM-6", "CM-7"], "vuln": ["RA-5", "SI-2"],
    },
    "ISO27005": {  # risk management (clause references)
        "network": ["8.3"], "logging": ["9.2"], "malware": ["8.2"], "crypto": ["8.2"],
        "auth": ["8.2"], "access": ["8.2"], "config": ["8.3"], "vuln": ["8.1"],
    },
    "ISO27035": {  # incident management
        "network": ["6.2"], "logging": ["6.1"], "malware": ["6.2"], "crypto": ["7.4"],
        "auth": ["7.4"], "access": ["7.4"], "config": ["5.3"], "vuln": ["5.3"],
    },
    "ISO22301": {  # business continuity (clause 8)
        "network": ["8.4"], "logging": ["8.4"], "malware": ["8.3"], "crypto": ["8.3"],
        "auth": ["8.4"], "access": ["8.4"], "config": ["8.3"], "vuln": ["8.3"],
    },
    "ISO20000": {  # IT service management (clause 8)
        "network": ["8.6.3"], "logging": ["8.6.3"], "malware": ["8.7.3"], "crypto": ["8.7.3"],
        "auth": ["8.7.3"], "access": ["8.7.3"], "config": ["8.6.2"], "vuln": ["8.6.2"],
    },
}

# Stagger schedules so a fleet does not run every probe at the same minute.
CRONS = ["0 2 * * *", "0 3 * * *", "0 4 * * *", "30 2 * * *", "30 3 * * *"]


def main() -> None:
    PS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Shared probe templates (once).
    for check in CHECKS:
        (PS_DIR / f"ps_{check['key']}.ps1").write_text(check["ps"], encoding="utf-8")

    # 2. Per-standard policy YAMLs.
    total = 0
    for std_key, std in STANDARDS.items():
        std_dir = POLICIES / std["dir"]
        std_dir.mkdir(parents=True, exist_ok=True)
        label = std["label"]
        for i, check in enumerate(CHECKS):
            controls = CONTROLS[std_key][check["domain"]]
            policy_id = f"{std_key.lower()}_{check['key']}"
            data = {
                "id": policy_id,
                "name": check["name"],
                "description": (
                    f"Verifies {check['summary']}. Aligned with {label} "
                    f"{', '.join(controls)}."
                ),
                "standard": std["yaml_value"],
                "control_ids": controls,
                "version": "1.0.0",
                "shell_preference": "powershell",
                "schedule_cron": CRONS[i % len(CRONS)],
                "remediation_mode": "report_only",
                "criteria": check["criteria"],
                "probes": [
                    {
                        "id": check["key"],
                        "description": check["name"],
                        "template_id": f"ps_{check['key']}",
                        "shell": "powershell",
                    }
                ],
            }
            (std_dir / f"{policy_id}.yaml").write_text(
                yaml.dump(data, sort_keys=False, default_flow_style=False, width=100),
                encoding="utf-8",
            )
            total += 1

    print(f"Wrote {len(CHECKS)} probe templates and {total} policies "
          f"({len(CHECKS)} checks x {len(STANDARDS)} standards).")


if __name__ == "__main__":
    main()
