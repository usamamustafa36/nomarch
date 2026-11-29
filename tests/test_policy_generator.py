"""Topic detection and standard handling in the Gemini policy generator."""

from pathlib import Path

import pytest
import yaml

from gateway.config import settings as gateway_settings
from gateway.generate_models import GeneratePoliciesRequest
from gateway.policy_generator import PolicyGenerator, _detect_topic
from gateway.standards import STANDARDS, normalize_standard

POLICIES_DIR = Path(__file__).resolve().parents[1] / "policies"


@pytest.fixture(autouse=True)
def no_llm(monkeypatch):
    monkeypatch.setattr(gateway_settings, "use_llm", False)


@pytest.fixture()
def generator() -> PolicyGenerator:
    return PolicyGenerator(POLICIES_DIR)


def test_registry_has_ten_standards():
    assert len(STANDARDS) == 10
    assert set(STANDARDS) == {
        "ISO27001", "ISO27002", "ISO27005", "ISO27017", "ISO27018",
        "ISO27035", "ISO27701", "ISO22301", "ISO20000", "NIST",
    }


def test_normalize_standard_variants():
    assert normalize_standard(None) == "ISO27001"
    assert normalize_standard("iso 27001") == "ISO27001"
    assert normalize_standard("ISO/IEC 27017") == "ISO27017"
    assert normalize_standard("ISO 20000-1") == "ISO20000"
    assert normalize_standard("NIST-800-53") == "NIST"
    assert normalize_standard("nist sp 800-53") == "NIST"
    assert normalize_standard("bogus") == "ISO27001"


def test_plain_password_prompt_is_local_not_ad():
    assert _detect_topic("generate a policy for password length on windows 11") == "local_password"
    assert _detect_topic("minimum password length policy") == "local_password"
    assert _detect_topic("account lockout policy") == "local_password"


def test_ad_only_when_explicitly_mentioned():
    assert _detect_topic("Active Directory password policy") == "ad_password"
    assert _detect_topic("audit fine-grained password policies") == "ad_password"
    assert _detect_topic("domain password policy") == "ad_password"


@pytest.mark.asyncio
async def test_windows11_password_generates_local_policy(generator):
    resp = await generator.generate(
        GeneratePoliciesRequest(prompt="password length on windows 11", count=1)
    )
    policy = resp.policies[0]
    assert policy.policy_id == "local_password_policy"
    assert "Get-AD" not in policy.powershell_script
    assert "net accounts" in policy.powershell_script


@pytest.mark.asyncio
async def test_nist_standard_rebrands_fallback(generator):
    resp = await generator.generate(
        GeneratePoliciesRequest(prompt="password policy", count=1, standard="NIST")
    )
    assert resp.standard == "NIST"
    data = yaml.safe_load(resp.policies[0].policy_yaml)
    assert data["standard"] == "NIST-800-53"
    assert data["control_ids"] == ["IA-5"]


@pytest.mark.asyncio
async def test_iso27017_rebrands_fallback(generator):
    resp = await generator.generate(
        GeneratePoliciesRequest(prompt="defender antivirus", count=1, standard="ISO27017")
    )
    assert resp.standard == "ISO27017"
    data = yaml.safe_load(resp.policies[0].policy_yaml)
    assert data["standard"] == "ISO27017"
    assert data["control_ids"] == ["12.2.1"]
    assert "ISO 27001" not in data.get("description", "")


@pytest.mark.asyncio
async def test_management_standard_gets_clause_fallback(generator):
    resp = await generator.generate(
        GeneratePoliciesRequest(prompt="firewall policy", count=1, standard="ISO22301")
    )
    data = yaml.safe_load(resp.policies[0].policy_yaml)
    assert data["standard"] == "ISO22301"
    assert data["control_ids"] == ["8"]


@pytest.mark.asyncio
async def test_save_to_disk_uses_standard_directory(tmp_path):
    gen = PolicyGenerator(tmp_path)
    resp = await gen.generate(
        GeneratePoliciesRequest(
            prompt="guest account", count=1, standard="ISO27018", save_to_disk=True
        )
    )
    policy = resp.policies[0]
    assert policy.saved_policy_path is not None
    assert (tmp_path / "iso27018" / f"{policy.policy_id}.yaml").exists()
    assert (tmp_path / "templates" / "powershell" / f"{policy.template_id}.ps1").exists()
