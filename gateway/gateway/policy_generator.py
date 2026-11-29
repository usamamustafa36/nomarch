"""Generate compliance policy packs and PowerShell templates with Gemini."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

import yaml

from gateway.config import settings
from gateway.generate_models import (
    GeneratedPolicyArtifact,
    GeneratePoliciesRequest,
    GeneratePoliciesResponse,
    RepairScriptRequest,
    RepairScriptResponse,
)
from gateway.llm_client import LLMClient
from compliance_shared.identifiers import (
    InvalidIdentifier,
    PathEscape,
    is_valid_identifier,
    safe_join,
    validate_identifier,
)
from gateway.admission import admit_script
from gateway.ps_validator import validate_policy_yaml, validate_powershell
from gateway.standards import STANDARDS, normalize_standard, rebrand_controls

logger = logging.getLogger(__name__)

# Backwards-compatible alias — callers/tests used the module-level helper.
_normalize_standard = normalize_standard


def _bump_version(version: object) -> str:
    """Patch-bump a semver-ish version string: 1.0.0 → 1.0.1, 2 → 2.0.1."""
    parts = str(version or "1.0.0").strip().split(".")
    while len(parts) < 3:
        parts.append("0")
    try:
        parts[-1] = str(int(parts[-1]) + 1)
    except ValueError:
        parts.append("1")
    return ".".join(parts)


def _detect_topic(prompt: str) -> str:
    p = prompt.lower()
    if any(
        w in p
        for w in [
            "defender",
            "antivirus",
            "anti-virus",
            "malware",
            "endpoint protection",
            "microsoft defender",
        ]
    ):
        return "defender"
    if any(w in p for w in ["firewall", "network security"]):
        return "firewall"
    # Active Directory only when the prompt explicitly asks for it — a plain
    # "password" prompt targets the local machine policy.
    if any(
        w in p
        for w in [
            "active directory",
            "fine-grained",
            "fgpp",
            "domain policy",
            "domain password",
            "domain controller",
            "domain account",
        ]
    ):
        return "ad_password"
    if any(w in p for w in ["password", "lockout"]):
        return "local_password"
    if any(w in p for w in ["guest account", "guest"]):
        return "guest"
    if any(w in p for w in ["event log", "audit", "logging"]):
        return "event_logging"
    if any(w in p for w in ["local admin", "administrator"]):
        return "local_admins"
    return "generic"


def _artifact_matches_topic(artifact: GeneratedPolicyArtifact, topic: str) -> bool:
    blob = (
        f"{artifact.policy_id} {artifact.policy_name} {artifact.policy_yaml} "
        f"{artifact.powershell_script}"
    ).lower()
    checks = {
        "defender": ["defender", "antivirus", "malware", "mpcomputerstatus"],
        "firewall": ["firewall"],
        "ad_password": ["password", "ad_domain", "fine_grained", "fgpp"],
        "local_password": ["password", "lockout"],
        "guest": ["guest"],
        "event_logging": ["event", "audit", "logging"],
        "local_admins": ["admin"],
    }
    terms = checks.get(topic, [])
    if not terms:
        return True
    if not any(t in blob for t in terms):
        return False
    if topic == "local_password" and ("active directory" in blob or "get-ad" in blob):
        # Prompt never asked for AD — an AD-flavored password policy is off-topic.
        return False
    return True


class PolicyGenerator:
    def __init__(
        self,
        policies_dir: Path,
        llm: LLMClient | None = None,
    ) -> None:
        self.policies_dir = policies_dir
        self.llm = llm or LLMClient()
        self.last_rejections: list[dict] = []

    async def generate(
        self,
        request: GeneratePoliciesRequest,
        provider: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
    ) -> GeneratePoliciesResponse:
        llm = LLMClient(provider=provider, api_key=api_key, model=model)
        self.last_rejections: list[dict] = []
        topic = _detect_topic(request.prompt)
        standard = normalize_standard(request.standard)
        std = STANDARDS[standard]
        label = std["label"]
        yaml_value = std["yaml_value"]

        system = (
            f"You are a {label} compliance architect for Windows endpoints. "
            f"Use your own expert knowledge of {label} and cite real, "
            "correct control identifiers from that standard. "
            "The policy you generate MUST directly address the user TASK — do not generate "
            "unrelated policies (e.g. do not output password policy when TASK is about Defender). "
            "Respond with valid JSON only — no markdown fences."
        )

        prompt = f"""TASK (you MUST generate policies for THIS topic only): {request.prompt}
Detected topic: {topic}
Generate exactly {request.count} distinct compliance policy pack(s).

Each policy must include:
1. policy_yaml — full YAML matching the policy schema
2. template_id — snake_case name starting with ps_
3. powershell_script — read-only PowerShell probe; print parseable key: value lines to stdout

Rules:
- standard: {yaml_value}
- control_ids: real {label} control identifiers
- id: unique snake_case
- probes[].template_id must match template_id
- PowerShell: read-only, exit 0 on success
- For Defender/antivirus: use Get-MpComputerStatus and check AntivirusEnabled, RealTimeProtectionEnabled
- Password policies target the LOCAL machine (net accounts / Get-LocalUser) unless the TASK
  explicitly mentions Active Directory or a domain — never use Get-AD* cmdlets otherwise

Return JSON:
{{
  "policies": [
    {{
      "policy_yaml": "<full yaml string>",
      "template_id": "ps_...",
      "powershell_script": "<full script>"
    }}
  ],
  "notes": "<optional>"
}}"""

        raw: dict[str, Any] = {}
        llm_used = False
        if settings.use_llm and await llm.is_available():
            llm_used = True
            raw = await llm.generate_json(
                prompt, system=system, temperature=0.2, timeout=300.0
            )

        artifacts = self._parse_and_validate(raw, request.save_to_disk, std["dir"])
        if topic != "generic":
            artifacts = [a for a in artifacts if _artifact_matches_topic(a, topic)]

        if not artifacts:
            raw = self._fallback_generate(request, topic, standard)
            if llm_used:
                raw["notes"] = (
                    (raw.get("notes") or "")
                    + " LLM output was missing or off-topic — used topic-matched template."
                ).strip()
            artifacts = self._parse_and_validate(raw, request.save_to_disk, std["dir"])

        return GeneratePoliciesResponse(
            policies=artifacts,
            model=llm.active_model_name,
            llm_provider=llm.provider_name,
            standard=standard,
            notes=raw.get("notes"),
            rejected=self.last_rejections,
        )

    def find_policy_file(self, policy_id: str, org_id: str | None = None) -> Path | None:
        """Resolve a policy file by exact, validated, tenant-aware lookup.

        SECURITY (Brief Part II §8, §9). This previously interpolated the
        model-controlled `policy_id` straight into a path and then into
        `rglob`, which allowed:
          * directory traversal — policy_id="../../etc/passwd"
          * glob injection — policy_id="*" matched an arbitrary first file
          * cross-tenant resolution — rglob returned another org's _custom file

        Now the identifier must satisfy a strict grammar, every candidate path is
        proven to stay inside policies_dir, and tenant-owned policies are looked
        up only under that tenant's own namespace. No globbing, no first-match.
        """
        try:
            validate_identifier(policy_id, field="policy_id")
        except InvalidIdentifier as exc:
            logger.warning("Rejected policy_id %r: %s", policy_id, exc)
            return None

        # 1. Tenant-owned policies first, scoped to the caller's own namespace.
        if org_id is not None:
            try:
                validate_identifier(org_id, field="org_id")
                # "_custom" is a trusted server-side constant, not caller input,
                # so it is not subject to the untrusted-identifier grammar. Only
                # org_id and policy_id are attacker-influenced and validated.
                custom_root = self.policies_dir / "_custom"
                path = safe_join(custom_root, org_id, policy_id, suffix=".yaml")
            except (InvalidIdentifier, PathEscape) as exc:
                logger.warning("Rejected tenant policy lookup: %s", exc)
                return None
            if path.is_file():
                return path

        # 2. Immutable built-ins, by exact standard directory.
        for std in STANDARDS.values():
            std_dir = std["dir"]
            if not is_valid_identifier(std_dir):
                continue
            try:
                path = safe_join(self.policies_dir, std_dir, policy_id, suffix=".yaml")
            except (InvalidIdentifier, PathEscape):
                continue
            if path.is_file():
                return path

        return None

    async def repair_script(
        self,
        request: RepairScriptRequest,
        provider: str | None = None,
        api_key: str | None = None,
        org_id: str | None = None,
        model: str | None = None,
    ) -> RepairScriptResponse:
        """Ask the LLM to fix a failing probe script, revalidate, and redeploy.

        On success the template file is overwritten and the policy YAML version
        is patch-bumped so its checksum changes — agents then re-run the check
        on their next poll.
        """
        llm = LLMClient(provider=provider, api_key=api_key, model=model)
        # org_id is SERVER-DERIVED from the authenticated key, never from the
        # request body (Brief Part II §7).
        policy_path = self.find_policy_file(request.policy_id, org_id)
        if not policy_path:
            return RepairScriptResponse(
                repaired=False,
                policy_id=request.policy_id,
                issues=["policy file not found"],
                model=llm.active_model_name,
            )
        data = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        probes = data.get("probes") or []
        template_id = probes[0].get("template_id") if probes else None
        template_path = (
            self.policies_dir / "templates" / "powershell" / f"{template_id}.ps1"
            if template_id
            else None
        )
        if not template_id or not template_path or not template_path.exists():
            return RepairScriptResponse(
                repaired=False,
                policy_id=request.policy_id,
                template_id=template_id,
                issues=["probe template not found"],
                model=llm.active_model_name,
            )
        script = template_path.read_text(encoding="utf-8")

        if not (settings.use_llm and await llm.is_available()):
            return RepairScriptResponse(
                repaired=False,
                policy_id=request.policy_id,
                template_id=template_id,
                issues=["llm unavailable"],
                model=llm.active_model_name,
            )

        system = (
            "You are a senior Windows PowerShell engineer fixing a compliance probe "
            "script that fails on real endpoints. Keep the script READ-ONLY, keep the "
            "same 'key: value' stdout contract the policy criteria expect, exit 0 on "
            "success, and never call cmdlets that modify system state. "
            "Respond with valid JSON only — no markdown fences."
        )
        prompt = f"""The PowerShell probe for this compliance policy fails when executed on Windows.

POLICY YAML:
{yaml.dump(data, sort_keys=False)[:4000]}

CURRENT SCRIPT ({template_id}.ps1):
{script[:6000]}

FAILURE (attempt {request.attempt}):
error_message: {request.error_message[:1500]}
stdout: {request.stdout[:2500]}
stderr: {request.stderr[:2500]}

Fix the script so it runs correctly on Windows 10/11 endpoints. Common causes:
missing modules (guard with try/catch and fall back to built-in commands), cmdlets
that need elevation (prefer variants that do not), wrong property names, locale-
dependent text parsing. Keep printing the same criteria keys as 'key: value' lines.

Return JSON:
{{
  "powershell_script": "<the full corrected script>",
  "notes": "<one-line summary of what was wrong and what you changed>"
}}"""

        raw = await llm.generate_json(prompt, system=system, temperature=0.2, timeout=300.0)
        fixed = (raw or {}).get("powershell_script") or ""
        if not fixed.strip():
            return RepairScriptResponse(
                repaired=False,
                policy_id=request.policy_id,
                template_id=template_id,
                issues=["llm returned no script"],
                model=llm.active_model_name,
            )
        # Full admission gate: lexical + AST. Fails closed (Brief Part II §11).
        issues = list(admit_script(fixed, context=f'repair {request.policy_id}').issues)
        if issues:
            logger.warning(
                "Rejected repaired script for %s: %s", request.policy_id, "; ".join(issues)
            )
            return RepairScriptResponse(
                repaired=False,
                policy_id=request.policy_id,
                template_id=template_id,
                issues=issues,
                notes=(raw or {}).get("notes"),
                model=llm.active_model_name,
            )

        if not fixed.strip().startswith("#"):
            fixed = f"# Template: {template_id}\n" + fixed
        template_path.write_text(fixed, encoding="utf-8")
        new_version = _bump_version(data.get("version"))
        data["version"] = new_version
        policy_path.write_text(yaml.dump(data, sort_keys=False), encoding="utf-8")
        logger.info(
            "Repaired %s (%s) — new version %s", request.policy_id, template_id, new_version
        )
        return RepairScriptResponse(
            repaired=True,
            policy_id=request.policy_id,
            template_id=template_id,
            new_version=new_version,
            script=fixed,
            notes=(raw or {}).get("notes"),
            model=llm.active_model_name,
        )

    def _fallback_generate(
        self, request: GeneratePoliciesRequest, topic: str, standard: str = "ISO27001"
    ) -> dict[str, Any]:
        """Topic-aware templates when LLM is unavailable or returns wrong policy type."""
        catalog: dict[str, list] = {
            "defender": [self._template_defender_antivirus],
            "ad_password": [
                self._template_ad_domain_password_policy,
                self._template_ad_fine_grained_password_policy,
            ],
            "local_password": [self._template_local_password_policy],
            "firewall": [self._template_firewall_enabled],
            "guest": [self._template_guest_account],
            "event_logging": [self._template_event_logging],
            "local_admins": [self._template_local_admins],
        }
        builders = catalog.get(topic) or catalog["defender"]
        policies = [b() for b in builders[: request.count]]
        if len(policies) < request.count and topic == "ad_password":
            while len(policies) < request.count and len(builders) > 1:
                policies.append(builders[1]())
        policies = policies[: request.count]
        if standard != "ISO27001":
            policies = [self._rebrand_policy(p, topic, standard) for p in policies]
        label = STANDARDS[standard]["label"]
        return {
            "policies": policies,
            "notes": f"Used built-in {label}-aligned template for topic: {topic}.",
        }

    def _rebrand_policy(
        self, policy: dict[str, str], topic: str, standard: str
    ) -> dict[str, str]:
        """Re-map a built-in ISO template's standard/control_ids to another standard."""
        std = STANDARDS[standard]
        try:
            data = yaml.safe_load(policy["policy_yaml"])
        except yaml.YAMLError:
            return policy
        if not isinstance(data, dict):
            return policy
        data["standard"] = std["yaml_value"]
        controls = rebrand_controls(standard, topic)
        if controls:
            data["control_ids"] = controls
        if isinstance(data.get("description"), str):
            data["description"] = re.sub(
                r"ISO\s*27001(\s+(and\s+)?A(\.\d+)+)*",
                std["label"],
                data["description"],
            ).strip()
        return {**policy, "policy_yaml": yaml.dump(data, sort_keys=False)}

    def _template_defender_antivirus(self) -> dict[str, str]:
        yaml_text = """id: defender_antivirus_enabled
name: Microsoft Defender Antivirus Status
description: >
  Verifies Microsoft Defender Antivirus is enabled with real-time protection and
  current signatures per ISO 27001 A.8.7 Protection against malware.
standard: ISO27001
control_ids:
  - A.8.7
  - A.8.16
version: "1.0.0"
shell_preference: powershell
schedule_cron: "0 2 * * *"
remediation_mode: report_only

criteria:
  antivirus_enabled: true
  real_time_protection_enabled: true
  am_service_enabled: true
  max_signature_age_days: 7
  tamper_protection_enabled: true

probes:
  - id: defender_status
    description: Check Microsoft Defender Antivirus status via Get-MpComputerStatus
    template_id: ps_defender_antivirus_status
    shell: powershell
"""
        ps = """# Microsoft Defender Antivirus status check
# Template: ps_defender_antivirus_status
try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    Write-Output "AntivirusEnabled: $($s.AntivirusEnabled)"
    Write-Output "RealTimeProtectionEnabled: $($s.RealTimeProtectionEnabled)"
    Write-Output "AMServiceEnabled: $($s.AMServiceEnabled)"
    Write-Output "AntispywareEnabled: $($s.AntispywareEnabled)"
    Write-Output "IoavProtectionEnabled: $($s.IoavProtectionEnabled)"
    Write-Output "TamperProtectionEnabled: $($s.IsTamperProtected)"
    Write-Output "AntivirusSignatureLastUpdated: $($s.AntivirusSignatureLastUpdated)"
    Write-Output "AntivirusSignatureAge: $($s.AntivirusSignatureAge)"
    Write-Output "AMProductVersion: $($s.AMProductVersion)"
    if ($s.AntivirusEnabled -and $s.RealTimeProtectionEnabled) {
        Write-Output "Status: Microsoft Defender is active (compliant)"
    } else {
        Write-Output "Status: Microsoft Defender is NOT fully enabled (non-compliant)"
    }
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    Write-Output "Hint: requires Windows with Microsoft Defender installed"
    exit 1
}
exit 0
"""
        return {
            "policy_yaml": yaml_text,
            "template_id": "ps_defender_antivirus_status",
            "powershell_script": ps,
        }

    def _template_firewall_enabled(self) -> dict[str, str]:
        yaml_text = """id: firewall_enabled
name: Windows Firewall Status
description: Verifies Windows Firewall is enabled on all profiles per ISO 27001 A.8.20.
standard: ISO27001
control_ids:
  - A.8.20
version: "1.0.0"
shell_preference: powershell
schedule_cron: "0 4 * * *"
remediation_mode: report_only

criteria:
  require_all_profiles_enabled: true
  profiles:
    - Domain
    - Private
    - Public

probes:
  - id: firewall_profiles
    description: Check firewall enabled state for all network profiles
    template_id: ps_firewall_status
    shell: powershell
"""
        ps = """# Windows Firewall profile status check
# Template: ps_firewall_status
try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop
    foreach ($p in $profiles) {
        Write-Output "Profile: $($p.Name) Enabled: $($p.Enabled)"
    }
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
exit 0
"""
        return {
            "policy_yaml": yaml_text,
            "template_id": "ps_firewall_status",
            "powershell_script": ps,
        }

    def _template_guest_account(self) -> dict[str, str]:
        yaml_text = """id: guest_account_disabled
name: Guest Account Disabled
description: Verifies the built-in Guest account is disabled per ISO 27001 A.8.2.
standard: ISO27001
control_ids:
  - A.8.2
version: "1.0.0"
shell_preference: powershell
schedule_cron: "0 5 * * *"
remediation_mode: report_only

criteria:
  guest_account_must_be_disabled: true

probes:
  - id: guest_account_status
    description: Check whether the built-in Guest account is disabled
    template_id: ps_guest_account
    shell: powershell
"""
        ps = """# Guest account status check
# Template: ps_guest_account
try {
    $guest = Get-LocalUser -Name "Guest" -ErrorAction Stop
    Write-Output "Guest account enabled: $($guest.Enabled)"
} catch {
    Write-Output "Guest account enabled: False"
}
exit 0
"""
        return {
            "policy_yaml": yaml_text,
            "template_id": "ps_guest_account",
            "powershell_script": ps,
        }

    def _template_event_logging(self) -> dict[str, str]:
        yaml_text = """id: event_logging
name: Event Logging Configuration
description: Verifies audit policy per ISO 27001 A.12.4.1.
standard: ISO27001
control_ids:
  - A.12.4.1
version: "1.0.0"
shell_preference: powershell
schedule_cron: "0 4 * * *"
remediation_mode: report_only

criteria:
  audit_logon: true
  audit_policy_change: true

probes:
  - id: audit_policy
    description: Read advanced audit policy configuration
    template_id: ps_event_logging
    shell: powershell
"""
        ps = """# Event logging / audit policy check
# Template: ps_event_logging
$audit = auditpol /get /category:* 2>&1 | Out-String
Write-Output $audit
exit 0
"""
        return {
            "policy_yaml": yaml_text,
            "template_id": "ps_event_logging",
            "powershell_script": ps,
        }

    def _template_local_admins(self) -> dict[str, str]:
        yaml_text = """id: local_admins
name: Local Administrators Audit
description: Audits local Administrators group per ISO 27001 A.8.2.
standard: ISO27001
control_ids:
  - A.8.2
version: "1.0.0"
shell_preference: powershell
schedule_cron: "0 3 * * *"
remediation_mode: report_only

criteria:
  max_local_admins: 3

probes:
  - id: local_admin_members
    description: List members of local Administrators group
    template_id: ps_local_admins
    shell: powershell
"""
        ps = """# Local administrators audit
# Template: ps_local_admins
$group = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
if ($group) { $group | ForEach-Object { Write-Output $_.Name } }
exit 0
"""
        return {
            "policy_yaml": yaml_text,
            "template_id": "ps_local_admins",
            "powershell_script": ps,
        }

    def _template_local_password_policy(self) -> dict[str, str]:
        yaml_text = """id: local_password_policy
name: Local Password Policy
description: >
  Verifies the local Windows password policy (minimum length, maximum age,
  history, lockout threshold) per ISO 27001 A.5.17 and A.8.5. Applies to
  standalone and workgroup machines, e.g. Windows 10/11 endpoints.
standard: ISO27001
control_ids:
  - A.5.17
  - A.8.5
version: "1.0.0"
shell_preference: powershell
schedule_cron: "0 2 * * *"
remediation_mode: report_only

criteria:
  min_password_length: 14
  max_password_age_days: 90
  password_history: 24
  lockout_threshold: 5

probes:
  - id: local_password_policy
    description: Read local account/password policy via net accounts
    template_id: ps_local_password_policy
    shell: powershell
"""
        ps = """# Local Windows password policy check (no Active Directory required)
# Template: ps_local_password_policy
try {
    $out = net accounts 2>&1 | Out-String
    Write-Output $out
    if ($out -match "Minimum password length[:\\s]+(\\S+)") {
        Write-Output "MinPasswordLength: $($Matches[1])"
    }
    if ($out -match "Maximum password age \\(days\\)[:\\s]+(\\S+)") {
        Write-Output "MaxPasswordAgeDays: $($Matches[1])"
    }
    if ($out -match "Length of password history maintained[:\\s]+(\\S+)") {
        Write-Output "PasswordHistoryCount: $($Matches[1])"
    }
    if ($out -match "Lockout threshold[:\\s]+(\\S+)") {
        Write-Output "LockoutThreshold: $($Matches[1])"
    }
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
exit 0
"""
        return {
            "policy_yaml": yaml_text,
            "template_id": "ps_local_password_policy",
            "powershell_script": ps,
        }

    def _template_ad_domain_password_policy(self) -> dict[str, str]:
        yaml_text = """id: ad_domain_password_policy
name: AD Domain Password Policy
description: >
  Verifies Active Directory default domain password policy settings per
  ISO 27001 A.5.17 and A.8.5 (minimum length, complexity, max age, lockout).
standard: ISO27001
control_ids:
  - A.5.17
  - A.8.5
version: "1.0.0"
shell_preference: powershell
schedule_cron: "0 2 * * *"
remediation_mode: report_only

criteria:
  min_password_length: 14
  max_password_age_days: 90
  password_complexity: true
  lockout_threshold: 5
  reversible_encryption: false

probes:
  - id: domain_password_policy
    description: Read AD default domain password policy
    template_id: ps_ad_domain_password_policy
    shell: powershell
"""
        ps = """# AD default domain password policy check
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
"""
        return {
            "policy_yaml": yaml_text,
            "template_id": "ps_ad_domain_password_policy",
            "powershell_script": ps,
        }

    def _template_ad_fine_grained_password_policy(self) -> dict[str, str]:
        yaml_text = """id: ad_fine_grained_password_policy
name: AD Fine-Grained Password Policy Audit
description: >
  Audits fine-grained password policies (FGPP) applied to privileged AD groups
  per ISO 27001 A.8.2 and A.5.17.
standard: ISO27001
control_ids:
  - A.8.2
  - A.5.17
version: "1.0.0"
shell_preference: powershell
schedule_cron: "0 3 * * *"
remediation_mode: report_only

criteria:
  min_password_length_privileged: 16
  require_fgpp_for_domain_admins: true
  privileged_groups:
    - "Domain Admins"

probes:
  - id: fgpp_audit
    description: List fine-grained password policies and subjects
    template_id: ps_ad_fine_grained_password_policy
    shell: powershell
"""
        ps = """# AD fine-grained password policy audit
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
"""
        return {
            "policy_yaml": yaml_text,
            "template_id": "ps_ad_fine_grained_password_policy",
            "powershell_script": ps,
        }

    def _parse_and_validate(
        self, raw: dict[str, Any], save_to_disk: bool, standard_dir: str = "iso27001"
    ) -> list[GeneratedPolicyArtifact]:
        artifacts: list[GeneratedPolicyArtifact] = []
        for item in raw.get("policies", []):
            if not isinstance(item, dict):
                continue
            yaml_text = item.get("policy_yaml", "")
            template_id = item.get("template_id", "")
            ps_script = item.get("powershell_script", "")

            if not yaml_text or not template_id or not ps_script:
                continue

            try:
                data = yaml.safe_load(yaml_text)
            except yaml.YAMLError as exc:
                logger.warning("Invalid YAML from LLM: %s", exc)
                continue

            if not isinstance(data, dict) or not data.get("id"):
                continue

            policy_id = data["id"]
            if not re.match(r"^ps_[a-z0-9_]+$", template_id):
                template_id = f"ps_{policy_id}"

            issues = (list(admit_script(ps_script, context=f'generate {template_id}').issues)
                      + validate_policy_yaml(data, template_id))
            if issues:
                logger.warning(
                    "Rejected generated policy %s: %s", policy_id, "; ".join(issues)
                )
                self.last_rejections.append({"policy_id": policy_id, "issues": issues})
                continue

            saved_policy = saved_template = None
            if save_to_disk:
                saved_policy, saved_template = self._save_artifacts(
                    policy_id, yaml_text, template_id, ps_script, standard_dir
                )

            artifacts.append(
                GeneratedPolicyArtifact(
                    policy_id=policy_id,
                    policy_name=data.get("name", policy_id),
                    control_ids=data.get("control_ids", []),
                    policy_yaml=yaml_text,
                    template_id=template_id,
                    powershell_script=ps_script,
                    saved_policy_path=saved_policy,
                    saved_template_path=saved_template,
                )
            )
        return artifacts

    def _save_artifacts(
        self,
        policy_id: str,
        yaml_text: str,
        template_id: str,
        ps_script: str,
        standard_dir: str = "iso27001",
    ) -> tuple[str, str]:
        policy_path = self.policies_dir / standard_dir / f"{policy_id}.yaml"
        template_path = self.policies_dir / "templates" / "powershell" / f"{template_id}.ps1"
        policy_path.parent.mkdir(parents=True, exist_ok=True)
        template_path.parent.mkdir(parents=True, exist_ok=True)
        policy_path.write_text(yaml_text, encoding="utf-8")
        if not ps_script.strip().startswith("#"):
            ps_script = f"# Template: {template_id}\n" + ps_script
        template_path.write_text(ps_script, encoding="utf-8")
        return str(policy_path), str(template_path)
