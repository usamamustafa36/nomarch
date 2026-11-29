"""Backend remediation job lifecycle tests."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client():
    from app.database import SessionLocal, init_db
    from app.main import app
    from app.seed import seed_database

    init_db()
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()

    with TestClient(app) as c:
        yield c


@pytest.fixture
def registered_agent(client) -> dict:
    resp = client.post(
        "/v1/agents/register",
        json={
            "enrollment_token": "demo-enrollment-token",
            "hostname": f"test-host-{uuid.uuid4().hex[:6]}",
            "os_version": "10.0.26100",
            "os_build": "26100",
            "agent_version": "0.1.0",
            "machine_id": uuid.uuid4().hex,
        },
    )
    assert resp.status_code == 200
    return resp.json()


def _submit_non_compliant_run(client, org_headers, agent: dict) -> tuple[str, str, str]:
    """Submit a run with one non-compliant finding + executable action."""
    run_id = str(uuid.uuid4())
    finding_id = str(uuid.uuid4())
    action_id = str(uuid.uuid4())
    body = {
        "id": run_id,
        "org_id": agent["org_id"],
        "agent_id": agent["agent_id"],
        "assignment_id": str(uuid.uuid4()),
        "policy_id": "firewall_enabled",
        "policy_version": "1.0.0",
        "status": "non_compliant",
        "findings": [
            {
                "id": finding_id,
                "status": "non_compliant",
                "title": "Firewall disabled",
                "description": "Firewall disabled on Public profile",
                "severity": "high",
                "remediation_actions": [
                    {
                        "id": action_id,
                        "title": "Enable Windows Firewall",
                        "description": "Enable all profiles",
                        "template_id": "ps_remediate_firewall",
                        "shell": "powershell",
                        "requires_approval": True,
                        "auto_apply": False,
                    }
                ],
            }
        ],
        "execution_results": [],
        "started_at": "2026-07-10T00:00:00",
    }
    resp = client.post(
        f"/v1/orgs/{agent['org_id']}/agents/{agent['agent_id']}/runs",
        json=body,
        headers=org_headers,
    )
    assert resp.status_code == 200, resp.text
    return run_id, finding_id, action_id


def test_create_remediation_denormalizes_action(client, org_headers, registered_agent):
    agent = registered_agent
    run_id, finding_id, action_id = _submit_non_compliant_run(client, org_headers, agent)

    resp = client.post(
        f"/v1/orgs/{agent['org_id']}/remediation",
        json={
            "finding_id": finding_id,
            "action_id": action_id,
            "agent_id": agent["agent_id"],
            "run_id": run_id,
            "approved_by": "tester@example.com",
        },
        headers=org_headers,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "approved"

    jobs = client.get(
        f"/v1/orgs/{agent['org_id']}/remediation", headers=org_headers
    ).json()
    job = next(j for j in jobs if j["finding_id"] == finding_id)
    assert job["template_id"] == "ps_remediate_firewall"
    assert job["policy_id"] == "firewall_enabled"
    assert job["shell"] == "powershell"


def test_agent_poll_and_status_transitions(client, org_headers, registered_agent):
    agent = registered_agent
    run_id, finding_id, action_id = _submit_non_compliant_run(client, org_headers, agent)
    client.post(
        f"/v1/orgs/{agent['org_id']}/remediation",
        json={
            "finding_id": finding_id,
            "action_id": action_id,
            "agent_id": agent["agent_id"],
            "run_id": run_id,
            "approved_by": "tester@example.com",
        },
        headers=org_headers,
    )

    poll_url = f"/v1/orgs/{agent['org_id']}/agents/{agent['agent_id']}/remediation"
    approved = client.get(poll_url, params={"status": "approved"}, headers=org_headers).json()
    assert len(approved) == 1
    job_id = approved[0]["id"]

    resp = client.post(
        f"{poll_url}/{job_id}/status", json={"status": "running"}, headers=org_headers
    )
    assert resp.status_code == 200

    resp = client.post(
        f"{poll_url}/{job_id}/status",
        json={"status": "completed", "exit_code": 0, "output": "Firewall remediation applied"},
        headers=org_headers,
    )
    assert resp.status_code == 200

    jobs = client.get(f"/v1/orgs/{agent['org_id']}/remediation", headers=org_headers).json()
    job = next(j for j in jobs if j["id"] == job_id)
    assert job["status"] == "completed"
    assert job["exit_code"] == 0
    assert job["started_at"] and job["completed_at"]

    # Terminal jobs cannot transition again
    resp = client.post(
        f"{poll_url}/{job_id}/status", json={"status": "running"}, headers=org_headers
    )
    assert resp.status_code == 409


def test_manual_action_without_template(client, org_headers, registered_agent):
    agent = registered_agent
    run_id = str(uuid.uuid4())
    finding_id = str(uuid.uuid4())
    action_id = str(uuid.uuid4())
    body = {
        "id": run_id,
        "org_id": agent["org_id"],
        "agent_id": agent["agent_id"],
        "assignment_id": str(uuid.uuid4()),
        "policy_id": "local_admins",
        "policy_version": "1.0.0",
        "status": "non_compliant",
        "findings": [
            {
                "id": finding_id,
                "status": "non_compliant",
                "title": "Too many admins",
                "description": "",
                "severity": "high",
                "remediation_actions": [
                    {
                        "id": action_id,
                        "title": "Review local administrators",
                        "description": "Manual review",
                        "requires_approval": True,
                        "auto_apply": False,
                    }
                ],
            }
        ],
        "execution_results": [],
        "started_at": "2026-07-10T00:00:00",
    }
    client.post(
        f"/v1/orgs/{agent['org_id']}/agents/{agent['agent_id']}/runs",
        json=body,
        headers=org_headers,
    )
    resp = client.post(
        f"/v1/orgs/{agent['org_id']}/remediation",
        json={
            "finding_id": finding_id,
            "action_id": action_id,
            "agent_id": agent["agent_id"],
            "run_id": run_id,
            "approved_by": "tester@example.com",
        },
        headers=org_headers,
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "manual"


def test_remediation_unknown_finding_404(client, org_headers, registered_agent):
    agent = registered_agent
    resp = client.post(
        f"/v1/orgs/{agent['org_id']}/remediation",
        json={
            "finding_id": str(uuid.uuid4()),
            "action_id": str(uuid.uuid4()),
            "agent_id": agent["agent_id"],
        },
        headers=org_headers,
    )
    assert resp.status_code == 404


def test_org_routes_require_api_key(client):
    assert client.get("/v1/orgs/org-demo/policies").status_code == 401
    assert client.get("/v1/orgs/org-demo/dashboard").status_code == 401
    assert (
        client.get("/v1/orgs/org-demo/policies", headers={"X-Api-Key": "wrong"}).status_code
        == 401
    )
    assert (
        client.get("/v1/orgs/org-demo/policies", headers={"X-Api-Key": "test-org-key"}).status_code
        == 200
    )
    assert (
        client.get("/v1/orgs/org-demo/policies", headers={"X-Api-Key": "test-admin-key"}).status_code
        == 200
    )
