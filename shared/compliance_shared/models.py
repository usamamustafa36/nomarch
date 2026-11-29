"""Shared Pydantic models for the compliance platform."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from compliance_shared.timeutil import utcnow


class ShellType(str, Enum):
    POWERSHELL = "powershell"
    CMD = "cmd"
    AUTO = "auto"


class ComplianceStatus(str, Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    PARTIAL = "partial"
    ERROR = "error"
    SKIPPED = "skipped"
    DEFERRED = "deferred"


class FailureClass(str, Enum):
    RETRYABLE = "retryable"
    PERMANENT = "permanent"
    NEEDS_ADMIN = "needs_admin"


class OSContext(BaseModel):
    os_version: str = Field(..., description="Windows version string")
    os_build: str = Field(..., description="OS build number")
    hostname: str
    domain_joined: bool = False
    domain_name: str | None = None
    elevation_available: bool = False
    powershell_version: str | None = None
    architecture: str = "x64"


class PolicyPack(BaseModel):
    id: str
    name: str
    description: str
    standard: str = "ISO27001"
    control_ids: list[str] = Field(default_factory=list)
    version: str = "1.0.0"
    shell_preference: ShellType = ShellType.AUTO
    schedule_cron: str | None = "0 2 * * *"
    remediation_mode: str = "report_only"


class PolicyAssignment(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    org_id: str
    agent_id: str | None = None
    policy_id: str
    policy_version: str
    policy_name: str
    policy_description: str
    control_ids: list[str] = Field(default_factory=list)
    standard: str = "ISO27001"
    shell_preference: ShellType = ShellType.AUTO
    schedule_cron: str | None = None
    checksum: str
    assigned_at: datetime = Field(default_factory=utcnow)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ProbeSpec(BaseModel):
    id: str
    description: str
    template_id: str
    shell: ShellType = ShellType.AUTO
    parameters: dict[str, Any] = Field(default_factory=dict)


class CheckPlan(BaseModel):
    policy_id: str
    probes: list[ProbeSpec] = Field(default_factory=list)
    shell_preference: ShellType = ShellType.AUTO
    evidence_required: list[str] = Field(default_factory=list)
    expected_criteria: dict[str, Any] = Field(default_factory=dict)
    notes: str | None = None


class CommandSpec(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    template_id: str
    shell: ShellType
    command: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: int = 60
    requires_elevation: bool = False
    description: str = ""


class ExecutionResult(BaseModel):
    command_id: UUID
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    elevated: bool = False


class ComplianceFinding(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    status: ComplianceStatus
    title: str
    description: str
    expected: str | None = None
    actual: str | None = None
    severity: str = "medium"
    control_ids: list[str] = Field(default_factory=list)
    evidence_snippet: str | None = None
    remediation_actions: list[RemediationAction] = Field(default_factory=list)
    # Provenance: how this verdict was reached — "llm" (AI-judged) or "rules"
    # (deterministic analyzer). analysis_model names the model when LLM-judged.
    analyzed_by: str | None = None
    analysis_model: str | None = None


class RemediationAction(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    title: str
    description: str
    template_id: str | None = None
    script: str | None = None
    shell: ShellType = ShellType.POWERSHELL
    requires_approval: bool = True
    auto_apply: bool = False


class RemediationJob(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    org_id: str
    agent_id: str
    finding_id: UUID
    action_id: UUID
    status: str = "pending"
    approved_by: str | None = None
    created_at: datetime = Field(default_factory=utcnow)


class ComplianceRun(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    org_id: str
    agent_id: str
    assignment_id: UUID
    policy_id: str
    policy_version: str
    status: ComplianceStatus
    findings: list[ComplianceFinding] = Field(default_factory=list)
    execution_results: list[ExecutionResult] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime | None = None
    error_message: str | None = None
    evidence_hash: str | None = None


class AgentRegistration(BaseModel):
    enrollment_token: str
    hostname: str
    os_version: str
    os_build: str
    agent_version: str = "0.1.0"
    machine_id: str | None = None


class AgentHeartbeat(BaseModel):
    agent_id: str
    org_id: str
    version: str
    os_build: str
    last_check_at: datetime | None = None
    gateway_reachable: bool = True
    status: str = "online"


class AgentRecord(BaseModel):
    id: str
    org_id: str
    hostname: str
    os_version: str
    os_build: str
    version: str
    status: str = "online"
    last_seen_at: datetime | None = None
    tags: list[str] = Field(default_factory=list)


class InterpretPolicyRequest(BaseModel):
    org_id: str
    policy: PolicyAssignment
    os_context: OSContext


class RecommendCommandsRequest(BaseModel):
    org_id: str
    check_plan: CheckPlan
    os_context: OSContext


class AnalyzeResultRequest(BaseModel):
    org_id: str
    command_spec: CommandSpec
    execution_result: ExecutionResult
    check_plan: CheckPlan
    expected_criteria: dict[str, Any] = Field(default_factory=dict)


class ClassifyFailureRequest(BaseModel):
    error_message: str
    exit_code: int | None = None
    stderr: str = ""


class ClassifyFailureResponse(BaseModel):
    failure_class: FailureClass
    retry_recommended: bool
    message: str
