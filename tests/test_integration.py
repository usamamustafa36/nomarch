"""Integration tests for compliance platform."""

import uuid

import pytest
from fastapi.testclient import TestClient

from gateway.catalog import PolicyCatalog
from gateway.services import ComplianceService


@pytest.fixture
def policy_catalog():
    from pathlib import Path
    policies_dir = Path(__file__).resolve().parents[1] / "policies"
    return PolicyCatalog(policies_dir)


@pytest.fixture
def api_client():
    from app.database import init_db
    from app.main import app
    from app.seed import seed_database
    from app.database import SessionLocal

    init_db()
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()

    with TestClient(app) as client:
        yield client


def test_policy_catalog_loads(policy_catalog):
    policies = policy_catalog.list_policies()
    assert len(policies) >= 3
    ids = {p["id"] for p in policies}
    assert "password_policy" in ids
    assert "local_admins" in ids
    assert "event_logging" in ids


def test_templates_loaded(policy_catalog):
    assert policy_catalog.get_template("ps_password_policy") is not None
    assert policy_catalog.get_template("ps_local_admins") is not None


def test_build_check_plan(policy_catalog):
    plan = policy_catalog.build_check_plan("password_policy")
    assert plan is not None
    assert plan["policy_id"] == "password_policy"
    assert len(plan["probes"]) >= 1


@pytest.mark.asyncio
async def test_analyze_password_compliant(policy_catalog):
    from gateway.llm_client import LLMClient

    service = ComplianceService(policy_catalog, llm=LLMClient())
    from compliance_shared.models import (
        AnalyzeResultRequest,
        CheckPlan,
        CommandSpec,
        ExecutionResult,
        ShellType,
    )

    cmd_id = uuid.uuid4()
    stdout = """
Minimum password length: 14
Maximum password age (days): 90
Password complexity requirements: Enabled
"""
    request = AnalyzeResultRequest(
        org_id="org-demo",
        command_spec=CommandSpec(
            template_id="ps_password_policy",
            shell=ShellType.POWERSHELL,
            command="net accounts",
        ),
        execution_result=ExecutionResult(command_id=cmd_id, exit_code=0, stdout=stdout),
        check_plan=CheckPlan(policy_id="password_policy", expected_criteria={"min_password_length": 14}),
        expected_criteria={"min_password_length": 14, "max_password_age_days": 90, "password_complexity": True},
    )
    finding = await service.analyze_result(request)
    assert finding.status.value == "compliant"


def test_backend_health(api_client):
    resp = api_client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_backend_policies(api_client):
    resp = api_client.get("/v1/orgs/org-demo/policies", headers={"X-Api-Key": "test-org-key"})
    assert resp.status_code == 200
    policies = resp.json()
    assert len(policies) >= 3
