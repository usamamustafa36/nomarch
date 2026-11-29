"""Request/response models for AI policy generation."""

from __future__ import annotations

from pydantic import BaseModel, Field


class GeneratePoliciesRequest(BaseModel):
    prompt: str = Field(
        ...,
        description='Natural language request, e.g. "generate 2 policies for Active Directory password policy"',
    )
    count: int = Field(default=2, ge=1, le=5)
    save_to_disk: bool = Field(
        default=False,
        description="Write generated YAML and PowerShell files under policies/",
    )
    standard: str = Field(
        default="ISO27001",
        description="Compliance standard to target — any key from GET /v1/standards "
        '(e.g. "ISO27001", "ISO27017", "NIST")',
    )


class GeneratedPolicyArtifact(BaseModel):
    policy_id: str
    policy_name: str
    control_ids: list[str]
    policy_yaml: str
    template_id: str
    powershell_script: str
    saved_policy_path: str | None = None
    saved_template_path: str | None = None


class RejectedPolicy(BaseModel):
    policy_id: str
    issues: list[str]


class RepairScriptRequest(BaseModel):
    policy_id: str = Field(..., description="Policy whose probe script is failing")
    error_message: str = Field(default="", description="Run-level error message")
    stdout: str = Field(default="", description="Captured stdout from the failing probe")
    stderr: str = Field(default="", description="Captured stderr from the failing probe")
    attempt: int = Field(default=1, ge=1, description="Repair attempt number (for context)")


class RepairScriptResponse(BaseModel):
    repaired: bool
    policy_id: str
    template_id: str | None = None
    new_version: str | None = None
    script: str | None = None
    issues: list[str] = []
    notes: str | None = None
    model: str = ""


class GeneratePoliciesResponse(BaseModel):
    policies: list[GeneratedPolicyArtifact]
    model: str
    llm_provider: str = "gemini"
    standard: str = "ISO27001"
    notes: str | None = None
    rejected: list[RejectedPolicy] = []
