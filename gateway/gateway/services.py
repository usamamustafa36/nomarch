"""Compliance intelligence services used by MCP tools and REST API."""

from __future__ import annotations

import re
import uuid
from typing import Any

import json

from compliance_shared.models import (
    AnalyzeResultRequest,
    CheckPlan,
    ClassifyFailureRequest,
    ClassifyFailureResponse,
    CommandSpec,
    ComplianceFinding,
    ComplianceStatus,
    FailureClass,
    InterpretPolicyRequest,
    RecommendCommandsRequest,
    RemediationAction,
    ShellType,
)

from gateway.catalog import PolicyCatalog
from gateway.config import settings
from gateway.llm_client import LLMClient


def _stringify(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, list)):
        return json.dumps(value)
    return str(value)


class ComplianceService:
    def __init__(
        self,
        catalog: PolicyCatalog,
        llm: LLMClient | None = None,
    ) -> None:
        self.catalog = catalog
        self.llm = llm or LLMClient()

    async def interpret_policy(self, request: InterpretPolicyRequest) -> CheckPlan:
        policy_id = request.policy.policy_id
        plan_data = self.catalog.build_check_plan(policy_id, org_id=request.org_id)

        if not plan_data:
            return CheckPlan(
                policy_id=policy_id,
                probes=[],
                notes=f"Unknown policy: {policy_id}",
            )

        if settings.use_llm:
            plan_data = await self.llm.enrich_check_plan(
                request.policy.policy_name,
                request.policy.policy_description,
                request.os_context.os_version,
                request.os_context.os_build,
                plan_data,
            )

        return CheckPlan.model_validate(plan_data)

    async def recommend_commands(
        self, request: RecommendCommandsRequest
    ) -> list[CommandSpec]:
        commands: list[CommandSpec] = []

        for probe in request.check_plan.probes:
            template_id = probe.template_id
            template_body = self.catalog.get_template(template_id)
            if not template_body:
                continue

            shell = self._resolve_shell(
                probe.shell,
                request.check_plan.shell_preference,
                template_id,
            )

            command = self._build_command(template_body, shell)
            commands.append(
                CommandSpec(
                    template_id=template_id,
                    shell=shell,
                    command=command,
                    parameters=probe.parameters,
                    description=probe.description,
                    requires_elevation=template_id.startswith("ps_elevated_"),
                )
            )

        return commands

    async def analyze_result(self, request: AnalyzeResultRequest) -> ComplianceFinding:
        policy = self.catalog.get_policy(request.check_plan.policy_id, org_id=request.org_id)
        policy_name = policy.get("name", request.check_plan.policy_id) if policy else request.check_plan.policy_id
        criteria = request.expected_criteria or request.check_plan.expected_criteria

        if request.execution_result.exit_code != 0:
            return ComplianceFinding(
                status=ComplianceStatus.ERROR,
                title="Command execution failed",
                description=request.execution_result.stderr or "Non-zero exit code",
                expected="Successful command execution",
                actual=f"Exit code {request.execution_result.exit_code}",
                severity="high",
                control_ids=policy.get("control_ids", []) if policy else [],
                evidence_snippet=request.execution_result.stdout[:500],
            )

        analysis: dict[str, Any]
        if settings.use_llm:
            analysis = await self.llm.analyze_compliance(
                policy_name,
                criteria,
                request.execution_result.stdout,
            )
        else:
            analysis = self.llm._deterministic_analyze(
                policy_name, criteria, request.execution_result.stdout
            )

        status_map = {
            "compliant": ComplianceStatus.COMPLIANT,
            "non_compliant": ComplianceStatus.NON_COMPLIANT,
            "partial": ComplianceStatus.PARTIAL,
            "error": ComplianceStatus.ERROR,
        }
        raw_status = str(analysis.get("status", "partial")).lower().replace(" ", "_")
        status = status_map.get(raw_status, ComplianceStatus.PARTIAL)

        remediation = []
        if status == ComplianceStatus.NON_COMPLIANT:
            remediation = self._suggest_remediation(
                request.check_plan.policy_id, analysis
            )

        return ComplianceFinding(
            status=status,
            title=analysis.get("title", "Compliance check result"),
            description=analysis.get("description", ""),
            expected=_stringify(analysis.get("expected")),
            actual=_stringify(analysis.get("actual")),
            severity=str(analysis.get("severity", "medium")).lower(),
            control_ids=policy.get("control_ids", []) if policy else [],
            evidence_snippet=request.execution_result.stdout[:500],
            remediation_actions=remediation,
            analyzed_by=analysis.get("analyzed_by", "rules"),
            analysis_model=analysis.get("analysis_model"),
        )

    async def classify_failure(
        self, request: ClassifyFailureRequest
    ) -> ClassifyFailureResponse:
        msg = request.error_message.lower()
        stderr = request.stderr.lower()

        if "access is denied" in msg or "access is denied" in stderr:
            return ClassifyFailureResponse(
                failure_class=FailureClass.NEEDS_ADMIN,
                retry_recommended=False,
                message="Elevation required to execute this check",
            )

        if "timed out" in msg or "timeout" in msg:
            return ClassifyFailureResponse(
                failure_class=FailureClass.RETRYABLE,
                retry_recommended=True,
                message="Command timed out; retry recommended",
            )

        if request.exit_code and request.exit_code < 0:
            return ClassifyFailureResponse(
                failure_class=FailureClass.RETRYABLE,
                retry_recommended=True,
                message="Process terminated unexpectedly",
            )

        return ClassifyFailureResponse(
            failure_class=FailureClass.PERMANENT,
            retry_recommended=False,
            message=request.error_message or "Permanent failure",
        )

    def _resolve_shell(
        self,
        probe_shell: ShellType,
        plan_shell: ShellType,
        template_id: str,
    ) -> ShellType:
        if probe_shell != ShellType.AUTO:
            return probe_shell
        if plan_shell != ShellType.AUTO:
            return plan_shell
        if template_id.startswith("cmd_"):
            return ShellType.CMD
        return ShellType.POWERSHELL

    def _build_command(self, template_body: str, shell: ShellType) -> str:
        lines = [
            line for line in template_body.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        return "\n".join(lines)

    # Keyword → remediation action. Matched against the policy id so every
    # standard's variant (iso27001_firewall_enabled, nist_firewall_enabled, …)
    # and the legacy bare ids all resolve to the same remediation template.
    _REMEDIATION_RULES: list[tuple[tuple[str, ...], dict[str, Any]]] = [
        (
            ("password",),
            {
                "title": "Enforce password policy",
                "description": "Set minimum password length to 14 and enable complexity",
                "template_id": "ps_remediate_password_policy",
            },
        ),
        (
            ("firewall",),
            {
                "title": "Enable Windows Firewall",
                "description": "Enable firewall on all network profiles (Domain, Private, Public)",
                "template_id": "ps_remediate_firewall",
            },
        ),
        (
            ("guest",),
            {
                "title": "Disable Guest account",
                "description": "Disable the built-in Guest local account",
                "template_id": "ps_remediate_guest_account",
            },
        ),
        (
            ("defender", "antivirus", "malware"),
            {
                "title": "Enable Microsoft Defender",
                "description": "Enable Defender antivirus and real-time protection",
                "template_id": "ps_remediate_defender",
            },
        ),
        (
            ("audit", "event_logging", "logging"),
            {
                "title": "Enable audit policies",
                "description": "Enable logon and policy change auditing",
                "template_id": "ps_remediate_event_logging",
            },
        ),
        (
            ("local_admin", "administrators"),
            {
                "title": "Review local administrators",
                "description": "Remove unauthorized accounts from the Administrators group",
                "template_id": None,  # review-only, no executable template
            },
        ),
    ]

    def _suggest_remediation(
        self, policy_id: str, analysis: dict[str, Any]
    ) -> list[RemediationAction]:
        pid = policy_id.lower()
        for keywords, spec in self._REMEDIATION_RULES:
            if any(k in pid for k in keywords):
                return [
                    RemediationAction(
                        title=spec["title"],
                        description=spec["description"],
                        template_id=spec.get("template_id"),
                        shell=ShellType.POWERSHELL if spec.get("template_id") else ShellType.AUTO,
                        requires_approval=True,
                        auto_apply=False,
                    )
                ]
        return []
