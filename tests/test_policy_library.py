"""The shipped policy library: >=20 policies per standard + deploy-by-standard."""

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
def agent(client) -> dict:
    resp = client.post(
        "/v1/agents/register",
        json={
            "enrollment_token": "demo-enrollment-token",
            "hostname": f"lib-host-{uuid.uuid4().hex[:6]}",
            "os_version": "10.0.26100",
            "os_build": "26100",
            "agent_version": "0.1.0",
            "machine_id": uuid.uuid4().hex,
        },
    )
    assert resp.status_code == 200
    return resp.json()


def test_every_standard_has_at_least_20_policies(client, org_headers):
    resp = client.get("/v1/orgs/org-demo/standards", headers=org_headers)
    assert resp.status_code == 200
    groups = {g["standard"]: g["policies"] for g in resp.json()}
    # 10 standards, each with >= 20 Windows policies
    assert len(groups) >= 10
    for standard, policies in groups.items():
        assert len(policies) >= 20, f"{standard} has only {len(policies)} policies"


def test_deploy_whole_standard_to_agent(client, org_headers, agent):
    resp = client.post(
        f"/v1/orgs/{agent['org_id']}/assignments/by-standard",
        json={"standard": "NIST-800-53", "agent_id": agent["agent_id"]},
        headers=org_headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["assigned"] >= 20
    assert all(pid.startswith("nist_") for pid in body["policy_ids"])

    # The agent now sees all of them in its assignment pull
    got = client.get(
        f"/v1/orgs/{agent['org_id']}/agents/{agent['agent_id']}/assignments",
        headers=org_headers,
    ).json()
    assert len({a["policy_id"] for a in got}) >= 20
    assert all(a["standard"] == "NIST-800-53" for a in got)


def test_redeploying_standard_is_idempotent(client, org_headers, agent):
    payload = {"standard": "ISO27001", "agent_id": agent["agent_id"]}
    first = client.post(
        f"/v1/orgs/{agent['org_id']}/assignments/by-standard",
        json=payload,
        headers=org_headers,
    ).json()
    second = client.post(
        f"/v1/orgs/{agent['org_id']}/assignments/by-standard",
        json=payload,
        headers=org_headers,
    ).json()
    assert first["assigned"] == second["assigned"]
    all_assigns = client.get(
        f"/v1/orgs/{agent['org_id']}/assignments", headers=org_headers
    ).json()
    iso_for_agent = [
        a
        for a in all_assigns
        if a["agent_id"] == agent["agent_id"] and a["policy_id"].startswith("iso27001_")
    ]
    # No duplicate stacking on re-deploy
    assert len(iso_for_agent) == len({a["policy_id"] for a in iso_for_agent})


def test_deploy_subset_of_standard(client, org_headers, agent):
    resp = client.post(
        f"/v1/orgs/{agent['org_id']}/assignments/by-standard",
        json={
            "standard": "ISO27001",
            "agent_id": agent["agent_id"],
            "policy_ids": ["iso27001_firewall_enabled", "iso27001_defender_antivirus"],
        },
        headers=org_headers,
    )
    assert resp.status_code == 200
    assert resp.json()["assigned"] == 2
