"""Compliance check orchestration loop."""

from __future__ import annotations

import hashlib
import logging
import random
import time

from compliance_shared.models import (
    AnalyzeResultRequest,
    ComplianceRun,
    ComplianceStatus,
    PolicyAssignment,
)
from compliance_shared.timeutil import utcnow

from agent.config import settings
from agent.core.agent_state import load_agent_state, save_agent_state
from agent.core.executor.router import CommandExecutor
from agent.core.gateway_client import GatewayClient
from agent.core.policy_receiver import PolicyReceiver
from agent.core.remediation import RemediationRunner
from agent.core.server_comm import ServerCommunicator

logger = logging.getLogger(__name__)


class ComplianceRunner:
    """Execute the full policy check workflow."""

    def __init__(
        self,
        server: ServerCommunicator,
        gateway: GatewayClient,
        receiver: PolicyReceiver,
    ) -> None:
        self.server = server
        self.gateway = gateway
        self.receiver = receiver
        self.executor = CommandExecutor()

    def run_assignment(self, assignment: PolicyAssignment) -> ComplianceRun:
        org_id = assignment.org_id
        os_context = self.server.get_os_context()
        run = ComplianceRun(
            org_id=org_id,
            agent_id=self.server.agent_id or "",
            assignment_id=assignment.id,
            policy_id=assignment.policy_id,
            policy_version=assignment.policy_version,
            status=ComplianceStatus.ERROR,
        )

        try:
            check_plan = self.gateway.interpret_policy(org_id, assignment, os_context)
            commands = self.gateway.recommend_commands(org_id, check_plan, os_context)

            if not commands:
                run.status = ComplianceStatus.SKIPPED
                run.error_message = "No commands generated for policy"
                run.completed_at = utcnow()
                return run

            findings = []
            exec_results = []

            for cmd in commands:
                logger.info("Executing template %s", cmd.template_id)
                exec_result = self.executor.execute(cmd)
                exec_results.append(exec_result)

                finding = self.gateway.analyze_result(
                    AnalyzeResultRequest(
                        org_id=org_id,
                        command_spec=cmd,
                        execution_result=exec_result,
                        check_plan=check_plan,
                        expected_criteria=assignment.metadata.get("criteria", {}),
                    )
                )
                findings.append(finding)

            run.execution_results = exec_results
            run.findings = findings
            run.status = self._aggregate_status(findings)
            run.evidence_hash = self._hash_evidence(exec_results)
            run.completed_at = utcnow()

        except Exception as exc:
            logger.exception("Policy run failed: %s", assignment.policy_id)
            run.error_message = str(exc)
            run.status = ComplianceStatus.ERROR
            run.completed_at = utcnow()

            try:
                classification = self.gateway.classify_failure(str(exc))
                if classification.retry_recommended:
                    run.status = ComplianceStatus.DEFERRED
            except Exception:
                pass

        return run

    def run_all(self) -> list[ComplianceRun]:
        assignments = self.receiver.sync()
        pending = self.receiver.get_pending(assignments)

        if not pending:
            logger.debug("No new or updated policy assignments")
            return []

        runs = []
        for assignment in pending:
            logger.info(
                "Running policy %s (v%s, checksum %s)",
                assignment.policy_id,
                assignment.policy_version,
                assignment.checksum[:8],
            )
            run = self.run_assignment(assignment)
            self.server.submit_run(run)
            if run.status != ComplianceStatus.ERROR:
                self.receiver.mark_completed(assignment, str(run.id))
            runs.append(run)
        return runs

    def _aggregate_status(self, findings) -> ComplianceStatus:
        if not findings:
            return ComplianceStatus.ERROR
        statuses = [f.status for f in findings]
        if any(s == ComplianceStatus.NON_COMPLIANT for s in statuses):
            return ComplianceStatus.NON_COMPLIANT
        if any(s == ComplianceStatus.ERROR for s in statuses):
            return ComplianceStatus.ERROR
        if any(s == ComplianceStatus.PARTIAL for s in statuses):
            return ComplianceStatus.PARTIAL
        return ComplianceStatus.COMPLIANT

    @staticmethod
    def _hash_evidence(exec_results) -> str:
        content = "".join(r.stdout + r.stderr for r in exec_results)
        return hashlib.sha256(content.encode()).hexdigest()[:32]


class AgentLoop:
    """Main agent polling loop."""

    def __init__(
        self,
        api_url: str | None = None,
        gateway_url: str | None = None,
        enrollment_token: str | None = None,
    ) -> None:
        self.server = ServerCommunicator(api_url)
        self.enrollment_token = enrollment_token
        self._gateway: GatewayClient | None = None
        self._receiver: PolicyReceiver | None = None
        self._runner: ComplianceRunner | None = None
        self._remediation: RemediationRunner | None = None

    def bootstrap(self) -> None:
        from agent.config import get_settings

        cfg = get_settings()
        state = load_agent_state()
        reg: dict

        if state and state.get("agent_id") and state.get("org_id"):
            self.server.agent_id = state["agent_id"]
            self.server.org_id = state["org_id"]
            self.server.api_key = state.get("api_key")
            try:
                self.server.heartbeat()
                reg = {
                    "agent_id": state["agent_id"],
                    "org_id": state["org_id"],
                    "gateway_url": cfg.gateway_url,
                    "gateway_api_key": cfg.gateway_api_key,
                }
                logger.info("Resumed agent %s", state["agent_id"])
            except Exception:
                reg = self.server.register(self.enrollment_token or cfg.enrollment_token)
                save_agent_state(reg["agent_id"], reg["org_id"], reg.get("api_key"))
                logger.info("Re-registered agent %s", reg["agent_id"])
        else:
            reg = self.server.register(self.enrollment_token or cfg.enrollment_token)
            save_agent_state(reg["agent_id"], reg["org_id"], reg.get("api_key"))
            logger.info("Registered agent %s for org %s", reg["agent_id"], reg["org_id"])

        gateway_url = cfg.gateway_url
        server_gateway = reg.get("gateway_url") or ""
        if server_gateway and "localhost" not in server_gateway and "127.0.0.1" not in server_gateway:
            gateway_url = server_gateway

        logger.info("Using gateway at %s (MCP/LLM)", gateway_url)
        self._gateway = GatewayClient(
            gateway_url=gateway_url,
            api_key=reg.get("gateway_api_key") or cfg.gateway_api_key,
        )
        self._receiver = PolicyReceiver(
            api_url=self.server.api_url,
            org_id=self.server.org_id or "",
            agent_id=self.server.agent_id or "",
            api_key=self.server.api_key,
        )
        self._runner = ComplianceRunner(self.server, self._gateway, self._receiver)
        self._remediation = RemediationRunner(
            self.server, self._gateway, self._receiver, self._runner.executor
        )

    def run_once(self) -> list[ComplianceRun]:
        if not self._runner:
            self.bootstrap()
        assert self._runner is not None
        gateway_ok = self._gateway.is_reachable() if self._gateway else False
        self.server.heartbeat(gateway_reachable=gateway_ok)

        # Remediation first: successful fixes invalidate their policy's completed
        # marker, so the run_all() below re-checks and verifies in the same cycle.
        if self._remediation:
            self._remediation.run_pending()

        return self._runner.run_all()

    def run_forever(self) -> None:
        interval = settings.poll_interval_seconds
        logger.info(
            "Agent daemon started — polling every %ds for policies and remediation",
            interval,
        )
        while True:
            try:
                if not self._runner:
                    self.bootstrap()
                runs = self.run_once()
                if runs:
                    logger.info("Completed %d policy run(s)", len(runs))
                else:
                    logger.debug("Idle — no pending policies")
            except KeyboardInterrupt:
                logger.info("Agent shutting down")
                break
            except Exception:
                logger.exception("Agent loop iteration failed")
            # Jitter avoids synchronized polling across a fleet of agents.
            time.sleep(interval * random.uniform(0.9, 1.1))
