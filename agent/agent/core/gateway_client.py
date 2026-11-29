"""REST client for org gateway MCP bridge."""

from __future__ import annotations

import httpx

from compliance_shared.models import (
    AnalyzeResultRequest,
    CheckPlan,
    ClassifyFailureResponse,
    CommandSpec,
    ComplianceFinding,
    InterpretPolicyRequest,
    OSContext,
    PolicyAssignment,
    RecommendCommandsRequest,
)

from agent.config import settings


class GatewayClient:
    def __init__(
        self,
        gateway_url: str | None = None,
        api_key: str | None = None,
    ) -> None:
        self.gateway_url = (gateway_url or settings.gateway_url).rstrip("/")
        self.api_key = api_key or settings.gateway_api_key
        self.headers = {"X-Org-Api-Key": self.api_key}

    def is_reachable(self) -> bool:
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.get(f"{self.gateway_url}/health")
                return resp.status_code == 200
        except Exception:
            return False

    def interpret_policy(
        self, org_id: str, policy: PolicyAssignment, os_context: OSContext
    ) -> CheckPlan:
        request = InterpretPolicyRequest(
            org_id=org_id, policy=policy, os_context=os_context
        )
        with httpx.Client(timeout=60.0) as client:
            resp = client.post(
                f"{self.gateway_url}/v1/interpret_policy",
                json=request.model_dump(mode="json"),
                headers=self.headers,
            )
            resp.raise_for_status()
            return CheckPlan.model_validate(resp.json())

    def recommend_commands(
        self, org_id: str, check_plan: CheckPlan, os_context: OSContext
    ) -> list[CommandSpec]:
        request = RecommendCommandsRequest(
            org_id=org_id, check_plan=check_plan, os_context=os_context
        )
        with httpx.Client(timeout=60.0) as client:
            resp = client.post(
                f"{self.gateway_url}/v1/recommend_commands",
                json=request.model_dump(mode="json"),
                headers=self.headers,
            )
            resp.raise_for_status()
            return [CommandSpec.model_validate(c) for c in resp.json()]

    def analyze_result(self, request: AnalyzeResultRequest) -> ComplianceFinding:
        with httpx.Client(timeout=120.0) as client:
            resp = client.post(
                f"{self.gateway_url}/v1/analyze_result",
                json=request.model_dump(mode="json"),
                headers=self.headers,
            )
            resp.raise_for_status()
            return ComplianceFinding.model_validate(resp.json())

    def get_template(self, template_id: str) -> str:
        with httpx.Client(timeout=30.0) as client:
            resp = client.get(
                f"{self.gateway_url}/v1/templates/{template_id}",
                headers=self.headers,
            )
            resp.raise_for_status()
            return resp.json()["content"]

    def classify_failure(
        self, error_message: str, exit_code: int | None = None, stderr: str = ""
    ) -> ClassifyFailureResponse:
        with httpx.Client(timeout=30.0) as client:
            resp = client.post(
                f"{self.gateway_url}/v1/classify_failure",
                json={
                    "error_message": error_message,
                    "exit_code": exit_code,
                    "stderr": stderr,
                },
                headers=self.headers,
            )
            resp.raise_for_status()
            return ClassifyFailureResponse.model_validate(resp.json())
