"""Per-org gateway isolation: a key bound to one org can only touch that org's
(plus shared built-in) policies. This is the enforcement point that keeps
multiple tenants on one VPS from ever seeing each other's data."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from gateway.api import create_api_app
from gateway.catalog import PolicyCatalog
from gateway.llm_client import LLMClient
from gateway.policy_generator import PolicyGenerator
from gateway.services import ComplianceService
from gateway.tenant_registry import TenantRegistry

KEY_A = "key-org-a-secret"
KEY_B = "key-org-b-secret"


def _write_policy(dirpath: Path, pid: str, owner: str | None) -> None:
    dirpath.mkdir(parents=True, exist_ok=True)
    data = {
        "id": pid,
        "name": pid,
        "description": "d",
        "standard": "CUSTOM" if owner else "NIST-800-53",
        "control_ids": [],
        "version": "1.0.0",
        "shell_preference": "powershell",
        "criteria": {"x": 1},
        "probes": [
            {"id": "p1", "description": "d", "template_id": "ps_x", "shell": "powershell"}
        ],
    }
    if owner:
        data["owner_org_id"] = owner
    (dirpath / f"{pid}.yaml").write_text(yaml.dump(data, sort_keys=False), encoding="utf-8")


@pytest.fixture
def policies_dir(tmp_path) -> Path:
    root = tmp_path / "policies"
    # shared built-in (no owner) + one private policy per org
    _write_policy(root / "nist", "shared_builtin", owner=None)
    _write_policy(root / "_custom" / "org-a", "custom_org_a__check", owner="org-a")
    _write_policy(root / "_custom" / "org-b", "custom_org_b__check", owner="org-b")
    # tenant registry mapping each key to its org
    (root / ".tenants.json").write_text(
        json.dumps({KEY_A: "org-a", KEY_B: "org-b"}), encoding="utf-8"
    )
    return root


@pytest.fixture
def client(policies_dir) -> TestClient:
    catalog = PolicyCatalog(policies_dir)
    service = ComplianceService(catalog, llm=LLMClient())
    generator = PolicyGenerator(policies_dir, llm=LLMClient())
    app = create_api_app(catalog, service, policy_generator=generator)
    return TestClient(app)


def _interpret_body(org_id: str, policy_id: str) -> dict:
    return {
        "org_id": org_id,
        "policy": {
            "org_id": org_id,
            "policy_id": policy_id,
            "policy_version": "1.0.0",
            "policy_name": policy_id,
            "policy_description": "d",
            "control_ids": [],
            "standard": "CUSTOM",
            "shell_preference": "powershell",
            "checksum": "x",
            "metadata": {},
        },
        "os_context": {"hostname": "h", "os_version": "10.0", "os_build": "1"},
    }


# --- registry + catalog units ------------------------------------------------


def test_registry_resolves_and_rejects(policies_dir):
    reg = TenantRegistry(policies_dir)
    assert reg.has_registry()
    assert reg.resolve(KEY_A) == "org-a"
    assert reg.resolve(KEY_B) == "org-b"
    assert reg.resolve("bogus") is None


def test_catalog_scopes_custom_policies(policies_dir):
    cat = PolicyCatalog(policies_dir)
    # shared visible to everyone (and to anonymous)
    assert cat.get_policy("shared_builtin", org_id="org-a") is not None
    assert cat.get_policy("shared_builtin", org_id="org-b") is not None
    # org A's custom policy is invisible to org B
    assert cat.get_policy("custom_org_a__check", org_id="org-a") is not None
    assert cat.get_policy("custom_org_a__check", org_id="org-b") is None
    assert cat.build_check_plan("custom_org_a__check", org_id="org-b") is None


# --- API enforcement ---------------------------------------------------------


def test_unknown_key_rejected(client):
    r = client.get("/v1/policies", headers={"X-Org-Api-Key": "bogus"})
    assert r.status_code == 401


def test_org_can_interpret_its_own_custom_policy(client):
    r = client.post(
        "/v1/interpret_policy",
        json=_interpret_body("org-a", "custom_org_a__check"),
        headers={"X-Org-Api-Key": KEY_A},
    )
    assert r.status_code == 200
    assert [p["template_id"] for p in r.json()["probes"]] == ["ps_x"]


def test_key_cannot_act_on_another_orgs_request(client):
    # org A's key, but the request claims to be org B → hard 403
    r = client.post(
        "/v1/interpret_policy",
        json=_interpret_body("org-b", "custom_org_b__check"),
        headers={"X-Org-Api-Key": KEY_A},
    )
    assert r.status_code == 403


def test_org_cannot_resolve_another_orgs_custom_policy(client):
    # org A asks (as itself) for org B's private policy id → scoped out, unknown
    r = client.post(
        "/v1/interpret_policy",
        json=_interpret_body("org-a", "custom_org_b__check"),
        headers={"X-Org-Api-Key": KEY_A},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["probes"] == []
    assert "Unknown policy" in (body.get("notes") or "")


def test_shared_builtin_visible_to_any_org(client):
    for key, org in [(KEY_A, "org-a"), (KEY_B, "org-b")]:
        r = client.post(
            "/v1/interpret_policy",
            json=_interpret_body(org, "shared_builtin"),
            headers={"X-Org-Api-Key": key},
        )
        assert r.status_code == 200
        assert [p["template_id"] for p in r.json()["probes"]] == ["ps_x"]


def test_org_cannot_repair_another_orgs_custom_policy(client):
    r = client.post(
        "/v1/repair_script",
        json={"policy_id": "custom_org_b__check", "error_message": "boom"},
        headers={"X-Org-Api-Key": KEY_A},
    )
    assert r.status_code == 403
