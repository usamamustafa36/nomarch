"""Generated-PowerShell validation tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from gateway.ps_validator import validate_policy_yaml, validate_powershell

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "policies" / "templates" / "powershell"

HALLUCINATED_SCRIPT = """
# PowerShell probe for AD USB Device Policy Audit
$minEnforcement = Get-ADDefaultDomainPolicy -ErrorAction SilentlyContinue | Select-Object -ExpandProperty MinUSBDevicePolicyEnforcement
if ($minEnforcement -eq $true) {
  Write-Output "Minimum USB Device Policy Enforcement: Enabled"
}
exit 0
"""


def test_hallucinated_cmdlet_rejected():
    issues = validate_powershell(HALLUCINATED_SCRIPT)
    assert any("Get-ADDefaultDomainPolicy" in i for i in issues), issues


def test_banned_patterns_rejected():
    assert validate_powershell("Invoke-Expression $payload")
    assert validate_powershell('Invoke-WebRequest -Uri "http://evil"')
    assert validate_powershell("Start-Process cmd.exe")
    assert validate_powershell("powershell -EncodedCommand abc")


def test_empty_script_rejected():
    assert validate_powershell("") == ["empty script"]
    assert validate_powershell("   \n  ") == ["empty script"]


def test_prose_hyphens_not_flagged():
    script = """
# Checks non-compliant Plug-and-Play settings, real-time protection
Write-Output "Status: non-compliant (re-check required)"
exit 0
"""
    assert validate_powershell(script) == []


_PROBES = [p for p in sorted(TEMPLATES_DIR.glob("*.ps1")) if "remediate" not in p.name]
_REMEDIATIONS = [p for p in sorted(TEMPLATES_DIR.glob("*.ps1")) if "remediate" in p.name]


@pytest.mark.parametrize("template", _PROBES, ids=lambda p: p.name)
def test_all_shipped_probes_pass_hardened(template: Path):
    """Read-only probes must pass the production (hardened) validator."""
    issues = validate_powershell(template.read_text(encoding="utf-8"))
    assert issues == [], f"{template.name}: {issues}"


@pytest.mark.parametrize("template", _REMEDIATIONS, ids=lambda p: p.name)
def test_remediation_templates_pass_baseline(template: Path):
    """Remediation scripts are a separate, hand-reviewed write path that does not
    flow through this validator in production. They are clean under the baseline
    cmdlet/banned-pattern checks (harden=False)."""
    body = template.read_text(encoding="utf-8")
    assert validate_powershell(body, harden=False) == []


def test_hardened_read_only_rejects_state_changing_remediation():
    """The cmdlet-based remediation scripts (Set-*/Disable-*) are correctly
    rejected by hardened read-only enforcement — demonstrating the check fires."""
    hits = [
        p.name for p in _REMEDIATIONS
        if validate_powershell(p.read_text(encoding="utf-8"), harden=True)
    ]
    # at least the Defender / firewall / guest cmdlet-based ones are caught
    assert any("defender" in h or "firewall" in h or "guest" in h for h in hits)


def test_yaml_cross_check():
    good = {"probes": [{"template_id": "ps_x"}], "criteria": {"a": 1}}
    assert validate_policy_yaml(good, "ps_x") == []

    assert validate_policy_yaml({"probes": [], "criteria": {"a": 1}}, "ps_x")
    assert validate_policy_yaml({"probes": [{"template_id": "ps_other"}], "criteria": {"a": 1}}, "ps_x")
    assert validate_policy_yaml({"probes": [{"template_id": "ps_x"}], "criteria": {}}, "ps_x")


async def test_llm_fallback_no_nameerror(monkeypatch):
    """Regression: LLM failure paths must degrade to {} without raising."""
    from gateway.config import settings as gw_settings
    from gateway.llm_client import LLMClient

    monkeypatch.setattr(gw_settings, "use_llm", True)
    # Gemini unconfigured (no API key): must degrade to {} without raising
    client = LLMClient(gemini_api_key="")
    assert await client.generate_json("test prompt") == {}
