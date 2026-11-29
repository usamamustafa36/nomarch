"""Org-defined custom standards: subset baselines, clone/tweak, author, deploy."""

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
            "hostname": f"custom-host-{uuid.uuid4().hex[:6]}",
            "os_version": "10.0.26100",
            "os_build": "26100",
            "agent_version": "0.1.0",
            "machine_id": uuid.uuid4().hex,
        },
    )
    assert resp.status_code == 200
    return resp.json()


ORG = "org-demo"


def _some_builtin_ids(client, org_headers, n=3) -> list[str]:
    groups = client.get(f"/v1/orgs/{ORG}/standards", headers=org_headers).json()
    nist = next(g for g in groups if g["standard"] == "NIST-800-53")
    return [p["id"] for p in nist["policies"][:n]]


def test_level1_pick_subset_and_save(client, org_headers):
    ids = _some_builtin_ids(client, org_headers, 3)
    resp = client.post(
        f"/v1/orgs/{ORG}/custom-standards",
        json={"name": "Acme Baseline", "policy_ids": ids},
        headers=org_headers,
    )
    assert resp.status_code == 200
    cs = resp.json()
    assert cs["policy_count"] == 3
    assert {p["id"] for p in cs["policies"]} == set(ids)

    # It shows up in the list, scoped to the org
    listing = client.get(f"/v1/orgs/{ORG}/custom-standards", headers=org_headers).json()
    assert any(c["id"] == cs["id"] and c["name"] == "Acme Baseline" for c in listing)


def test_seed_from_based_on_standard(client, org_headers):
    resp = client.post(
        f"/v1/orgs/{ORG}/custom-standards",
        json={"name": "From ISO", "based_on": "ISO27001"},
        headers=org_headers,
    )
    assert resp.status_code == 200
    assert resp.json()["policy_count"] >= 20


def test_add_and_remove_members(client, org_headers):
    cs = client.post(
        f"/v1/orgs/{ORG}/custom-standards",
        json={"name": "Editable"},
        headers=org_headers,
    ).json()
    ids = _some_builtin_ids(client, org_headers, 2)
    added = client.post(
        f"/v1/orgs/{ORG}/custom-standards/{cs['id']}/members",
        json={"policy_ids": ids},
        headers=org_headers,
    ).json()
    assert added["policy_count"] == 2
    # Idempotent add
    again = client.post(
        f"/v1/orgs/{ORG}/custom-standards/{cs['id']}/members",
        json={"policy_ids": ids},
        headers=org_headers,
    ).json()
    assert again["policy_count"] == 2
    removed = client.delete(
        f"/v1/orgs/{ORG}/custom-standards/{cs['id']}/members/{ids[0]}",
        headers=org_headers,
    ).json()
    assert removed["policy_count"] == 1


def test_level2_clone_with_threshold_override(client, org_headers, tmp_path, monkeypatch):
    # Isolate the on-disk custom policies to a temp policies dir copy.
    import shutil
    from pathlib import Path

    from app.config import settings

    import app.custom_standards as cstd

    src = Path(__file__).resolve().parents[1] / "policies"
    dst = tmp_path / "policies"
    shutil.copytree(src, dst)
    monkeypatch.setattr(settings, "policies_dir", str(dst))
    monkeypatch.setattr(cstd, "reload_gateway_catalog", lambda org: True)

    cs = client.post(
        f"/v1/orgs/{ORG}/custom-standards",
        json={"name": "Hardened"},
        headers=org_headers,
    ).json()
    resp = client.post(
        f"/v1/orgs/{ORG}/custom-standards/{cs['id']}/clone",
        json={
            "source_policy_id": "nist_local_password_policy",
            "name": "Password 16 chars",
            "criteria": {"min_password_length": 16},
        },
        headers=org_headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    clone = next(p for p in body["policies"] if p["custom"])
    assert clone["criteria"].get("min_password_length") == 16
    # The clone is org-owned and does NOT leak into the built-in browser
    groups = client.get(f"/v1/orgs/{ORG}/standards", headers=org_headers).json()
    all_builtin_ids = {p["id"] for g in groups for p in g["policies"]}
    assert clone["id"] not in all_builtin_ids


def test_level3_author_new_check(client, org_headers, tmp_path, monkeypatch):
    import shutil
    from pathlib import Path

    from app.config import settings

    import app.custom_standards as cstd

    src = Path(__file__).resolve().parents[1] / "policies"
    dst = tmp_path / "policies"
    shutil.copytree(src, dst)
    monkeypatch.setattr(settings, "policies_dir", str(dst))
    monkeypatch.setattr(cstd, "reload_gateway_catalog", lambda org: True)

    cs = client.post(
        f"/v1/orgs/{ORG}/custom-standards",
        json={"name": "Bespoke"},
        headers=org_headers,
    ).json()
    resp = client.post(
        f"/v1/orgs/{ORG}/custom-standards/{cs['id']}/policies",
        json={
            "name": "Screen Saver Lock",
            "description": "Screen locks after idle.",
            "template_id": "ps_screen_lock_timeout",
            "criteria": {"timeout_seconds": 600},
            "control_ids": ["AC-11"],
        },
        headers=org_headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    authored = next(p for p in body["policies"] if p["custom"])
    assert authored["name"] == "Screen Saver Lock"
    # A YAML now exists on disk in the org's private _custom/<org_id>/ dir
    assert (dst / "_custom" / ORG / f"{authored['id']}.yaml").exists()


def test_deploy_custom_standard_to_agent(client, org_headers, agent):
    ids = _some_builtin_ids(client, org_headers, 3)
    cs = client.post(
        f"/v1/orgs/{agent['org_id']}/custom-standards",
        json={"name": "Deploy Me", "policy_ids": ids},
        headers=org_headers,
    ).json()
    resp = client.post(
        f"/v1/orgs/{agent['org_id']}/assignments/by-custom-standard",
        json={"custom_standard_id": cs["id"], "agent_id": agent["agent_id"]},
        headers=org_headers,
    )
    assert resp.status_code == 200
    assert resp.json()["assigned"] == 3

    got = client.get(
        f"/v1/orgs/{agent['org_id']}/agents/{agent['agent_id']}/assignments",
        headers=org_headers,
    ).json()
    assert {a["policy_id"] for a in got} >= set(ids)

    # Re-deploy is idempotent
    second = client.post(
        f"/v1/orgs/{agent['org_id']}/assignments/by-custom-standard",
        json={"custom_standard_id": cs["id"], "agent_id": agent["agent_id"]},
        headers=org_headers,
    ).json()
    assert second["assigned"] == 3


def test_cross_org_cannot_add_foreign_custom_policy(client, org_headers):
    # A made-up/foreign policy id is rejected by the ownership filter.
    cs = client.post(
        f"/v1/orgs/{ORG}/custom-standards",
        json={"name": "Guarded"},
        headers=org_headers,
    ).json()
    resp = client.post(
        f"/v1/orgs/{ORG}/custom-standards/{cs['id']}/members",
        json={"policy_ids": ["custom_other_org__secret_check"]},
        headers=org_headers,
    )
    assert resp.status_code == 404
