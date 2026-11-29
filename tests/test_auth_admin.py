"""User auth (JWT), superadmin org provisioning, and audit log."""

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
def admin_token(client) -> str:
    resp = client.post(
        "/v1/auth/login",
        json={"email": "admin@test.local", "password": "test-password-123"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["role"] == "superadmin"
    return data["token"]


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_login_rejects_bad_password(client):
    resp = client.post(
        "/v1/auth/login",
        json={"email": "admin@test.local", "password": "wrong"},
    )
    assert resp.status_code == 401


def test_me_returns_identity(client, admin_token):
    resp = client.get("/v1/auth/me", headers=_bearer(admin_token))
    assert resp.status_code == 200
    assert resp.json()["email"] == "admin@test.local"
    assert resp.json()["role"] == "superadmin"


def test_me_requires_token(client):
    assert client.get("/v1/auth/me").status_code == 401


def test_admin_org_lifecycle_and_org_scoped_login(client, admin_token):
    # Create an org
    resp = client.post(
        "/v1/admin/orgs",
        json={"name": f"Acme Corp {uuid.uuid4().hex[:4]}"},
        headers=_bearer(admin_token),
    )
    assert resp.status_code == 200
    org = resp.json()
    assert org["id"].startswith("org-acme-corp")
    assert org["enrollment_token"] and org["api_key"]
    assert org["auto_repair_enabled"] is True

    # It appears in the list
    listing = client.get("/v1/admin/orgs", headers=_bearer(admin_token)).json()
    assert any(o["id"] == org["id"] for o in listing)

    # Patch: set a Gemini key + disable self-healing
    resp = client.patch(
        f"/v1/admin/orgs/{org['id']}",
        json={"gemini_api_key": "AIza-test", "auto_repair_enabled": False},
        headers=_bearer(admin_token),
    )
    assert resp.status_code == 200
    assert resp.json()["gemini_key_set"] is True
    assert resp.json()["auto_repair_enabled"] is False

    # Add an org user and sign in as them
    email = f"user-{uuid.uuid4().hex[:6]}@acme.test"
    resp = client.post(
        f"/v1/admin/orgs/{org['id']}/users",
        json={"email": email, "password": "hunter2hunter2", "role": "org_admin"},
        headers=_bearer(admin_token),
    )
    assert resp.status_code == 200

    login = client.post(
        "/v1/auth/login", json={"email": email, "password": "hunter2hunter2"}
    )
    assert login.status_code == 200
    user_token = login.json()["token"]
    assert login.json()["org_id"] == org["id"]

    # Org user can read their own org…
    resp = client.get(f"/v1/orgs/{org['id']}/agents", headers=_bearer(user_token))
    assert resp.status_code == 200
    # …but not another org, and not admin routes
    assert client.get("/v1/orgs/org-demo/agents", headers=_bearer(user_token)).status_code == 401
    assert client.get("/v1/admin/orgs", headers=_bearer(user_token)).status_code == 401


def test_admin_routes_reject_org_api_key(client, org_headers):
    assert client.get("/v1/admin/orgs", headers=org_headers).status_code == 401


def test_admin_routes_accept_admin_api_key(client, admin_headers):
    assert client.get("/v1/admin/orgs", headers=admin_headers).status_code == 200


def test_superadmin_token_opens_org_routes(client, admin_token):
    resp = client.get("/v1/orgs/org-demo/agents", headers=_bearer(admin_token))
    assert resp.status_code == 200


def test_audit_trail_records_events(client, admin_token, admin_headers):
    client.post(
        "/v1/admin/orgs",
        json={"name": f"Audit Co {uuid.uuid4().hex[:4]}"},
        headers=_bearer(admin_token),
    )
    events = client.get("/v1/admin/audit", headers=admin_headers).json()
    actions = {e["action"] for e in events}
    assert "login" in actions
    assert "org_created" in actions


# --- Self-service org signup (POST /v1/auth/register) -----------------------

def test_register_creates_org_and_auto_logs_in(client):
    resp = client.post(
        "/v1/auth/register",
        json={"email": "owner@newco.com", "password": "newco-pass-123", "org_name": "New Co"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["role"] == "org_admin"
    assert data["org_id"].startswith("org-new-co")
    assert data["token"]  # auto-login token returned

    # the returned org_admin JWT can read its own org's data
    scoped = client.get(
        f"/v1/orgs/{data['org_id']}/agents", headers=_bearer(data["token"])
    )
    assert scoped.status_code == 200


def test_register_duplicate_email_rejected(client):
    body = {"email": "dup@newco.com", "password": "newco-pass-123", "org_name": "Dup Co"}
    assert client.post("/v1/auth/register", json=body).status_code == 200
    second = client.post(
        "/v1/auth/register",
        json={"email": "dup@newco.com", "password": "newco-pass-123", "org_name": "Other Co"},
    )
    assert second.status_code == 409


def test_register_then_login_works(client):
    client.post(
        "/v1/auth/register",
        json={"email": "login@newco.com", "password": "newco-pass-123", "org_name": "Login Co"},
    )
    resp = client.post(
        "/v1/auth/login",
        json={"email": "login@newco.com", "password": "newco-pass-123"},
    )
    assert resp.status_code == 200
    assert resp.json()["role"] == "org_admin"


def test_register_short_password_rejected(client):
    resp = client.post(
        "/v1/auth/register",
        json={"email": "short@newco.com", "password": "short", "org_name": "Short Co"},
    )
    assert resp.status_code == 422


def test_register_isolates_new_org_from_others(client):
    a = client.post(
        "/v1/auth/register",
        json={"email": "a@iso.com", "password": "iso-pass-1234", "org_name": "Iso A"},
    ).json()
    b = client.post(
        "/v1/auth/register",
        json={"email": "b@iso.com", "password": "iso-pass-1234", "org_name": "Iso B"},
    ).json()
    # A's token must not reach B's org
    cross = client.get(f"/v1/orgs/{b['org_id']}/agents", headers=_bearer(a["token"]))
    assert cross.status_code in (401, 403)


def test_register_duplicate_org_name_blocked(client):
    body = {"email": "first@acme.com", "password": "acme-pass-1234", "org_name": "Acme Inc"}
    assert client.post("/v1/auth/register", json=body).status_code == 200
    # a different person trying to re-register the SAME org is blocked (one admin/org)
    second = client.post(
        "/v1/auth/register",
        json={"email": "second@acme.com", "password": "acme-pass-1234", "org_name": "Acme Inc"},
    )
    assert second.status_code == 409
    assert "already exists" in second.json()["detail"].lower()


# --- Zero-touch installer endpoints -----------------------------------------

def test_agent_package_served(client):
    resp = client.get("/v1/agent-package.tar.gz")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/gzip"
    import io, tarfile
    with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tar:
        names = tar.getnames()
    assert any(n.endswith("agent/main.py") for n in names)
    assert any("compliance_shared" in n for n in names)


def test_install_script_personalized(client, admin_token):
    org = client.get("/v1/admin/orgs", headers=_bearer(admin_token)).json()[0]
    token = org["enrollment_token"]
    resp = client.get(f"/v1/install.ps1?token={token}")
    assert resp.status_code == 200
    body = resp.text
    assert token in body
    assert "__TOKEN__" not in body and "__SERVER__" not in body
    assert "Register-ScheduledTask" in body


def test_install_script_bad_token(client):
    assert client.get("/v1/install.ps1?token=nope").status_code == 404


def _org_token(client, admin_token) -> tuple[str, str]:
    org = client.get("/v1/admin/orgs", headers=_bearer(admin_token)).json()[0]
    return org["enrollment_token"], org["id"]


def test_installer_server_derives_from_host(client, admin_token):
    """A fresh deploy self-configures: the server baked into the installer is the
    host the client actually reached, so no env change is needed per deployment."""
    token, _ = _org_token(client, admin_token)
    resp = client.get(
        f"/v1/install.ps1?token={token}", headers={"host": "203.0.113.7:8000"}
    )
    assert "$Server   = 'http://203.0.113.7:8000'" in resp.text
    # ...and the same host flows into the .bat download URL.
    bat = client.get(
        f"/v1/install.bat?token={token}", headers={"host": "203.0.113.7:8000"}
    ).text
    assert "http://203.0.113.7:8000/v1/install.ps1" in bat


def test_installer_server_honors_forwarded_host(client, admin_token):
    """Behind a reverse proxy, the original host wins over the proxy's own."""
    token, _ = _org_token(client, admin_token)
    resp = client.get(
        f"/v1/install.ps1?token={token}",
        headers={"host": "internal:8000", "x-forwarded-host": "nomarch.corp.example"},
    )
    assert "$Server   = 'http://nomarch.corp.example:8000'" in resp.text


def test_enrollment_api_url_derives_from_host(client, admin_token):
    _, org_id = _org_token(client, admin_token)
    data = client.get(
        f"/v1/orgs/{org_id}/enrollment",
        headers={**_bearer(admin_token), "host": "203.0.113.7:3000",
                 "x-forwarded-host": "nomarch.corp.example"},
    ).json()
    # Hostname is borrowed from the request; the API's own port (8000) is applied,
    # never the frontend's (:3000).
    assert data["api_url"] == "http://nomarch.corp.example:8000"
