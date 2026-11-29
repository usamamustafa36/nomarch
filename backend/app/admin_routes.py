"""Authentication and superadmin org/user management routes."""

from __future__ import annotations

import re
import secrets
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.audit import audit
from app.auth import bearer_payload, create_token, hash_password, verify_password
from app.config import settings
from app.database import Agent, AuditLog, Organization, SessionLocal, Tenant, User


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


auth_router = APIRouter()


class LoginRequest(BaseModel):
    email: str
    password: str


@auth_router.post("/auth/login")
def login(body: LoginRequest, db: Session = Depends(get_db)) -> dict:
    user = db.query(User).filter(func.lower(User.email) == body.email.lower()).first()
    if not user or not verify_password(body.password, user.password_hash):
        audit(db, action="login_failed", actor=body.email, detail={"reason": "bad credentials"})
        raise HTTPException(status_code=401, detail="Invalid email or password")
    token = create_token(
        user_id=user.id, email=user.email, role=user.role, org_id=user.org_id
    )
    audit(db, action="login", actor=user.email, org_id=user.org_id)
    return {
        "token": token,
        "email": user.email,
        "role": user.role,
        "org_id": user.org_id or settings.default_org_id,
    }


@auth_router.get("/auth/me")
def me(authorization: str = Header(default="")) -> dict:
    payload = bearer_payload(authorization)
    if not payload:
        raise HTTPException(status_code=401, detail="Not signed in")
    return {
        "email": payload.get("email"),
        "role": payload.get("role"),
        "org_id": payload.get("org_id") or settings.default_org_id,
    }


class RegisterRequest(BaseModel):
    email: str = Field(..., pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(..., min_length=8, max_length=128)
    org_name: str = Field(..., min_length=2, max_length=120)


@auth_router.post("/auth/register")
def register(body: RegisterRequest, db: Session = Depends(get_db)) -> dict:
    """Self-service org onboarding: create a brand-new organization (its own
    tenant + credentials) and its first org_admin user, then auto-sign-in.
    This is how a new company starts using the multi-tenant platform."""
    if db.query(User).filter(func.lower(User.email) == body.email.lower()).first():
        raise HTTPException(status_code=409, detail="That email is already registered — sign in instead.")

    # One organization has exactly one admin: if this org already exists, there is
    # already an admin controlling its agents, so self-service signup is blocked.
    # A second person joins via an invite from that admin, not by re-registering.
    base_slug = "org-" + re.sub(r"[^a-z0-9]+", "-", body.org_name.lower()).strip("-")[:32]
    if not base_slug.strip("-").replace("org-", ""):
        raise HTTPException(status_code=422, detail="Please enter a valid organization name.")
    if db.query(Organization).filter(Organization.id == base_slug).first() or (
        db.query(Organization).filter(func.lower(Organization.name) == body.org_name.strip().lower()).first()
    ):
        raise HTTPException(
            status_code=409,
            detail="That organization already exists and has an admin. Ask them to invite you.",
        )

    # A brand-new organization gets its own isolated tenant + credentials.
    slug = base_slug
    tenant = Tenant(id=f"tenant-{slug[4:]}", name=body.org_name)
    db.add(tenant)
    org = Organization(
        id=slug,
        tenant_id=tenant.id,
        name=body.org_name,
        enrollment_token=secrets.token_urlsafe(24),
        api_key=secrets.token_urlsafe(24),
        gateway_api_key=secrets.token_urlsafe(24),  # unique per org — gateway trust
        gateway_url=settings.gateway_url,
    )
    db.add(org)
    user = User(
        email=body.email,
        password_hash=hash_password(body.password),
        role="org_admin",
        org_id=org.id,
    )
    db.add(user)
    db.commit()

    from app.tenant_registry import sync_registry

    sync_registry(db)  # publish the new org's gateway key so the gateway trusts it
    audit(db, action="org_registered", actor=user.email, org_id=org.id,
          detail={"name": org.name, "self_service": True})

    token = create_token(user_id=user.id, email=user.email, role=user.role, org_id=org.id)
    return {"token": token, "email": user.email, "role": user.role, "org_id": org.id}


def require_admin(
    x_api_key: str = Header(default="", alias="X-Api-Key"),
    authorization: str = Header(default=""),
) -> str:
    """Superadmin JWT or the admin API key."""
    if x_api_key and x_api_key == settings.admin_api_key:
        return "admin-api-key"
    payload = bearer_payload(authorization)
    if payload and payload.get("role") == "superadmin":
        return str(payload.get("email"))
    raise HTTPException(status_code=401, detail="Admin credentials required")


admin_router = APIRouter(prefix="/admin")


class CreateOrgRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    gemini_api_key: str | None = None  # the org's LLM key (any provider)
    llm_provider: str | None = Field(default=None, pattern="^(gemini|grok)$")


class UpdateOrgRequest(BaseModel):
    name: str | None = None
    gemini_api_key: str | None = None
    llm_provider: str | None = Field(default=None, pattern="^(gemini|grok)$")
    auto_repair_enabled: bool | None = None
    gateway_url: str | None = None


class CreateUserRequest(BaseModel):
    email: str = Field(..., pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(..., min_length=8)
    role: str = Field(default="viewer", pattern="^(org_admin|viewer)$")


def _org_slug(name: str, db: Session) -> str:
    base = "org-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:32]
    slug = base
    while db.query(Organization).filter(Organization.id == slug).first():
        slug = f"{base}-{uuid.uuid4().hex[:4]}"
    return slug


def _org_payload(org: Organization, agent_count: int, user_count: int) -> dict:
    return {
        "id": org.id,
        "name": org.name,
        "enrollment_token": org.enrollment_token,
        "api_key": org.api_key,
        "gateway_url": org.gateway_url,
        "gemini_key_set": bool(org.gemini_api_key),
        "llm_provider": org.llm_provider or "gemini",
        "auto_repair_enabled": org.auto_repair_enabled,
        "agent_count": agent_count,
        "user_count": user_count,
        "created_at": org.created_at.isoformat(),
    }


@admin_router.get("/orgs")
def list_orgs(
    db: Session = Depends(get_db), actor: str = Depends(require_admin)
) -> list[dict]:
    orgs = db.query(Organization).order_by(Organization.created_at).all()
    agent_counts = {
        oid: n
        for oid, n in db.query(Agent.org_id, func.count(Agent.id)).group_by(Agent.org_id)
    }
    user_counts = {
        oid: n
        for oid, n in db.query(User.org_id, func.count(User.id)).group_by(User.org_id)
    }
    return [
        _org_payload(o, agent_counts.get(o.id, 0), user_counts.get(o.id, 0))
        for o in orgs
    ]


@admin_router.post("/orgs")
def create_org(
    body: CreateOrgRequest,
    db: Session = Depends(get_db),
    actor: str = Depends(require_admin),
) -> dict:
    tenant = db.query(Tenant).first()
    if not tenant:
        tenant = Tenant(id="tenant-msp", name="MSP")
        db.add(tenant)
    org = Organization(
        id=_org_slug(body.name, db),
        tenant_id=tenant.id,
        name=body.name,
        enrollment_token=secrets.token_urlsafe(24),
        api_key=secrets.token_urlsafe(24),
        gateway_api_key=secrets.token_urlsafe(24),  # unique per org — the gateway
        gateway_url=settings.gateway_url,           # authenticates AND identifies by this
        gemini_api_key=body.gemini_api_key,
        llm_provider=body.llm_provider,
    )
    db.add(org)
    db.commit()
    from app.tenant_registry import sync_registry

    sync_registry(db)  # publish the new org's key so the gateway trusts it
    audit(db, action="org_created", actor=actor, org_id=org.id, detail={"name": org.name})
    return _org_payload(org, 0, 0)


@admin_router.patch("/orgs/{org_id}")
def update_org(
    org_id: str,
    body: UpdateOrgRequest,
    db: Session = Depends(get_db),
    actor: str = Depends(require_admin),
) -> dict:
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    changed = {}
    if body.name is not None:
        org.name = body.name
        changed["name"] = body.name
    if body.gemini_api_key is not None:
        org.gemini_api_key = body.gemini_api_key or None
        changed["gemini_api_key"] = "set" if body.gemini_api_key else "cleared"
    if body.llm_provider is not None:
        org.llm_provider = body.llm_provider
        changed["llm_provider"] = body.llm_provider
    if body.auto_repair_enabled is not None:
        org.auto_repair_enabled = body.auto_repair_enabled
        changed["auto_repair_enabled"] = body.auto_repair_enabled
    if body.gateway_url is not None:
        org.gateway_url = body.gateway_url
        changed["gateway_url"] = body.gateway_url
    db.commit()
    audit(db, action="org_updated", actor=actor, org_id=org.id, detail=changed)
    agent_count = db.query(Agent).filter(Agent.org_id == org.id).count()
    user_count = db.query(User).filter(User.org_id == org.id).count()
    return _org_payload(org, agent_count, user_count)


@admin_router.post("/orgs/{org_id}/users")
def create_user(
    org_id: str,
    body: CreateUserRequest,
    db: Session = Depends(get_db),
    actor: str = Depends(require_admin),
) -> dict:
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    if db.query(User).filter(func.lower(User.email) == body.email.lower()).first():
        raise HTTPException(status_code=409, detail="Email already registered")
    user = User(
        email=body.email,
        password_hash=hash_password(body.password),
        role=body.role,
        org_id=org_id,
    )
    db.add(user)
    db.commit()
    audit(
        db,
        action="user_created",
        actor=actor,
        org_id=org_id,
        detail={"email": body.email, "role": body.role},
    )
    return {"id": user.id, "email": user.email, "role": user.role, "org_id": org_id}


@admin_router.get("/audit")
def admin_audit(
    db: Session = Depends(get_db), actor: str = Depends(require_admin)
) -> list[dict]:
    rows = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(300).all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "actor": r.actor,
            "action": r.action,
            "detail": r.detail,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]
