"""Seed data and policy catalog loader."""

from __future__ import annotations

import logging
import secrets

from sqlalchemy.orm import Session

from app.auth import hash_password
from app.config import settings
from app.database import Organization, PolicyDefinition, Tenant, User
from app.policy_loader import _checksum, load_policies_from_disk, resolve_policies_dir

logger = logging.getLogger("uvicorn.error")


def _seed_superadmin(db: Session) -> None:
    if db.query(User).filter(User.role == "superadmin").first():
        return
    password = settings.admin_password or secrets.token_urlsafe(12)
    db.add(
        User(
            email=settings.admin_email,
            password_hash=hash_password(password),
            role="superadmin",
            org_id=None,
        )
    )
    db.commit()
    if settings.admin_password:
        logger.info("Seeded superadmin %s (password from ADMIN_PASSWORD env)", settings.admin_email)
    else:
        logger.warning(
            "Seeded superadmin %s with generated password: %s (set ADMIN_PASSWORD to pin it)",
            settings.admin_email,
            password,
        )


def seed_database(db: Session) -> None:
    if db.query(Tenant).first():
        org = db.query(Organization).filter(Organization.id == settings.default_org_id).first()
        if org:
            if "localhost" in (org.gateway_url or ""):
                org.gateway_url = settings.gateway_url
            if settings.org_api_key and org.api_key != settings.org_api_key:
                org.api_key = settings.org_api_key
                logger.info("Org %s API key pinned from ORG_API_KEY env", org.id)
            logger.info("Org %s API key: %s", org.id, org.api_key)
            db.commit()
        _seed_superadmin(db)
        return

    tenant = Tenant(id="tenant-msp", name="Demo MSP")
    db.add(tenant)

    enrollment_token = (
        secrets.token_urlsafe(24)
        if settings.auto_generate_enrollment_token
        else settings.enrollment_token
    )
    org = Organization(
        id=settings.default_org_id,
        tenant_id=tenant.id,
        name="Demo Organization",
        enrollment_token=enrollment_token,
        api_key=settings.org_api_key or secrets.token_urlsafe(24),
        gateway_api_key=settings.gateway_api_key,
        gateway_url=settings.gateway_url,
    )
    db.add(org)
    logger.info(
        "Seeded org %s — enrollment token: %s, API key: %s",
        org.id,
        org.enrollment_token,
        org.api_key,
    )

    policies_dir = resolve_policies_dir()

    for data in load_policies_from_disk(policies_dir):
        policy = PolicyDefinition(
            id=data["id"],
            name=data["name"],
            description=data.get("description", ""),
            standard=data.get("standard", "ISO27001"),
            control_ids=data.get("control_ids", []),
            version=data.get("version", "1.0.0"),
            shell_preference=data.get("shell_preference", "auto"),
            schedule_cron=data.get("schedule_cron"),
            criteria=data.get("criteria", {}),
            checksum=_checksum(data),
        )
        db.add(policy)

    db.commit()
    _seed_superadmin(db)
