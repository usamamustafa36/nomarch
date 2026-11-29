"""SQLAlchemy ORM models."""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime

from compliance_shared.timeutil import utcnow

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

from app.config import settings


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    name: Mapped[str] = mapped_column(String(255))
    enrollment_token: Mapped[str] = mapped_column(String(255))
    api_key: Mapped[str] = mapped_column(String(255), default=lambda: secrets.token_urlsafe(24))
    # Unique per org so the gateway can authenticate AND identify the caller.
    # The dev/seed org pins this to "dev-gateway-key"; everything else is random.
    gateway_api_key: Mapped[str] = mapped_column(
        String(255), default=lambda: secrets.token_urlsafe(24)
    )
    gateway_url: Mapped[str] = mapped_column(String(512), default="http://localhost:8100")
    # Server-side LLM key so autonomous flows (self-healing) work with nobody in
    # the browser; falls back to the server env key when null. The column is named
    # gemini_api_key for history but holds the key for whichever provider the org
    # uses (see llm_provider).
    gemini_api_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    llm_provider: Mapped[str | None] = mapped_column(String(32), nullable=True)  # "gemini" | "grok"
    auto_repair_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    agents: Mapped[list["Agent"]] = relationship(back_populates="organization")
    assignments: Mapped[list["PolicyAssignmentRecord"]] = relationship(
        back_populates="organization"
    )


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"))
    machine_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    hostname: Mapped[str] = mapped_column(String(255))
    os_version: Mapped[str] = mapped_column(String(128))
    os_build: Mapped[str] = mapped_column(String(64))
    version: Mapped[str] = mapped_column(String(32), default="0.1.0")
    status: Mapped[str] = mapped_column(String(32), default="online")
    tags: Mapped[list] = mapped_column(JSON, default=list)
    cert_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Source IP the agent connects from — the reliable way to tell apart machines
    # that share a Windows hostname.
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    organization: Mapped["Organization"] = relationship(back_populates="agents")


class PolicyDefinition(Base):
    __tablename__ = "policy_definitions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    standard: Mapped[str] = mapped_column(String(64), default="ISO27001")
    control_ids: Mapped[list] = mapped_column(JSON, default=list)
    version: Mapped[str] = mapped_column(String(32))
    shell_preference: Mapped[str] = mapped_column(String(32), default="auto")
    schedule_cron: Mapped[str | None] = mapped_column(String(64), nullable=True)
    criteria: Mapped[dict] = mapped_column(JSON, default=dict)
    checksum: Mapped[str] = mapped_column(String(64))
    # NULL = built-in policy shared by every org (the shipped library). When set,
    # the policy is private to one org (an authored or cloned/tweaked check) and
    # only that org may see, assign, or deploy it.
    owner_org_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)


class CustomStandard(Base):
    """An org-defined baseline: a named collection of checks the org runs.

    Members may reference built-in library policies (a saved subset) or the org's
    own cloned/authored policies. Deploying a custom standard assigns all members.
    """

    __tablename__ = "custom_standards"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    # The built-in standard this baseline was seeded from, if any (e.g. "NIST-800-53").
    based_on: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    members: Mapped[list["CustomStandardMember"]] = relationship(
        back_populates="custom_standard", cascade="all, delete-orphan"
    )


class CustomStandardMember(Base):
    __tablename__ = "custom_standard_members"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    custom_standard_id: Mapped[str] = mapped_column(
        ForeignKey("custom_standards.id"), index=True
    )
    policy_id: Mapped[str] = mapped_column(ForeignKey("policy_definitions.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    custom_standard: Mapped["CustomStandard"] = relationship(back_populates="members")


class PolicyAssignmentRecord(Base):
    __tablename__ = "policy_assignments"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"))
    policy_id: Mapped[str] = mapped_column(ForeignKey("policy_definitions.id"))
    agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    agent_tags: Mapped[list] = mapped_column(JSON, default=list)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    organization: Mapped["Organization"] = relationship(back_populates="assignments")
    policy: Mapped["PolicyDefinition"] = relationship()


class ComplianceRunRecord(Base):
    __tablename__ = "compliance_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(64))
    agent_id: Mapped[str] = mapped_column(String(64))
    assignment_id: Mapped[str] = mapped_column(String(64))
    policy_id: Mapped[str] = mapped_column(String(64))
    policy_version: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32))
    findings: Mapped[list] = mapped_column(JSON, default=list)
    execution_results: Mapped[list] = mapped_column(JSON, default=list)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class RemediationJobRecord(Base):
    __tablename__ = "remediation_jobs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id: Mapped[str] = mapped_column(String(64))
    agent_id: Mapped[str] = mapped_column(String(64))
    finding_id: Mapped[str] = mapped_column(String(64))
    action_id: Mapped[str] = mapped_column(String(64))
    # Denormalized from the finding's remediation action at creation time so the
    # agent poll is a plain indexed query instead of a findings-JSON scan.
    run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    policy_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action_title: Mapped[str | None] = mapped_column(String(255), nullable=True)
    template_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    script: Mapped[str | None] = mapped_column(Text, nullable=True)
    shell: Mapped[str] = mapped_column(String(32), default="powershell")
    # Lifecycle: pending -> approved -> running -> completed | failed; manual = nothing executable
    status: Mapped[str] = mapped_column(String(32), default="pending")
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    output: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class User(Base):
    """Dashboard user. superadmin manages all orgs; org_admin/viewer are org-scoped."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(32), default="viewer")  # superadmin | org_admin | viewer
    org_id: Mapped[str | None] = mapped_column(ForeignKey("organizations.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    actor: Mapped[str] = mapped_column(String(255), default="system")
    action: Mapped[str] = mapped_column(String(64), index=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class RepairAttempt(Base):
    """One self-healing attempt: a failing probe script sent to Gemini for repair."""

    __tablename__ = "repair_attempts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id: Mapped[str] = mapped_column(String(64), index=True)
    policy_id: Mapped[str] = mapped_column(String(64), index=True)
    run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # sha of (policy_id + normalized error text) — attempts are budgeted per signature
    error_signature: Mapped[str] = mapped_column(String(64), index=True)
    attempt_no: Mapped[int] = mapped_column(Integer, default=1)
    # repaired | failed | needs_review (budget exhausted, human required)
    status: Mapped[str] = mapped_column(String(32))
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


engine = create_engine(settings.database_url, connect_args={"check_same_thread": False} if settings.database_url.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
