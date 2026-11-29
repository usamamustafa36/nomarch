"""MCP server exposing compliance intelligence tools."""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from compliance_shared.models import (
    AnalyzeResultRequest,
    CheckPlan,
    ClassifyFailureRequest,
    CommandSpec,
    ComplianceFinding,
    ClassifyFailureResponse,
    InterpretPolicyRequest,
    OSContext,
    PolicyAssignment,
    RecommendCommandsRequest,
)

from gateway.catalog import PolicyCatalog
from gateway.config import settings
from gateway.services import ComplianceService

logger = logging.getLogger(__name__)


def create_mcp_server(catalog: PolicyCatalog, service: ComplianceService) -> FastMCP:
    mcp = FastMCP("compliance-gateway")

    @mcp.tool()
    async def interpret_policy(
        org_id: str,
        policy_json: str,
        os_context_json: str,
    ) -> str:
        """Translate a policy assignment into an executable CheckPlan."""
        policy = PolicyAssignment.model_validate_json(policy_json)
        os_context = OSContext.model_validate_json(os_context_json)
        request = InterpretPolicyRequest(
            org_id=org_id, policy=policy, os_context=os_context
        )
        plan = await service.interpret_policy(request)
        return plan.model_dump_json()

    @mcp.tool()
    async def recommend_commands(
        org_id: str,
        check_plan_json: str,
        os_context_json: str,
    ) -> str:
        """Generate allowlisted CommandSpec entries from a CheckPlan."""
        check_plan = CheckPlan.model_validate_json(check_plan_json)
        os_context = OSContext.model_validate_json(os_context_json)
        request = RecommendCommandsRequest(
            org_id=org_id, check_plan=check_plan, os_context=os_context
        )
        commands = await service.recommend_commands(request)
        return json.dumps([c.model_dump(mode="json") for c in commands])

    @mcp.tool()
    async def analyze_result(
        org_id: str,
        command_spec_json: str,
        execution_result_json: str,
        check_plan_json: str,
        expected_criteria_json: str = "{}",
    ) -> str:
        """Analyze command output and return a ComplianceFinding."""
        from compliance_shared.models import ExecutionResult

        request = AnalyzeResultRequest(
            org_id=org_id,
            command_spec=CommandSpec.model_validate_json(command_spec_json),
            execution_result=ExecutionResult.model_validate_json(execution_result_json),
            check_plan=CheckPlan.model_validate_json(check_plan_json),
            expected_criteria=json.loads(expected_criteria_json),
        )
        finding = await service.analyze_result(request)
        return finding.model_dump_json()

    @mcp.tool()
    async def suggest_remediation(
        org_id: str,
        finding_json: str,
    ) -> str:
        """Return remediation actions for a non-compliant finding."""
        finding = ComplianceFinding.model_validate_json(finding_json)
        return json.dumps([a.model_dump(mode="json") for a in finding.remediation_actions])

    @mcp.tool()
    async def classify_failure(
        error_message: str,
        exit_code: int | None = None,
        stderr: str = "",
    ) -> str:
        """Classify an execution failure for retry logic."""
        request = ClassifyFailureRequest(
            error_message=error_message,
            exit_code=exit_code,
            stderr=stderr,
        )
        result = await service.classify_failure(request)
        return result.model_dump_json()

    @mcp.resource("iso27001://controls/{control_id}")
    def get_control(control_id: str) -> str:
        """ISO 27001 control reference text."""
        controls = {
            "A.8.5": "Secure authentication — password and authentication management",
            "A.8.2": "Privileged access rights — restrict and manage admin access",
            "A.12.4.1": "Event logging — record user activities and security events",
        }
        return controls.get(control_id, f"Control {control_id}")

    @mcp.resource("templates://powershell/{template_id}")
    def get_ps_template(template_id: str) -> str:
        """Vetted PowerShell template by ID."""
        body = catalog.get_template(template_id)
        return body or f"Template not found: {template_id}"

    return mcp
