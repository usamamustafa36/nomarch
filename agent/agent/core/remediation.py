"""Fetch, execute, and report approved remediation jobs."""

from __future__ import annotations

import logging

from compliance_shared.models import CommandSpec, ShellType

from agent.config import settings
from agent.core.executor.router import CommandExecutor
from agent.core.gateway_client import GatewayClient
from agent.core.policy_receiver import PolicyReceiver
from agent.core.server_comm import ServerCommunicator

logger = logging.getLogger(__name__)

MAX_REPORT_OUTPUT = 65536


class RemediationRunner:
    """Execute approved remediation jobs and trigger re-verification."""

    def __init__(
        self,
        server: ServerCommunicator,
        gateway: GatewayClient,
        receiver: PolicyReceiver,
        executor: CommandExecutor | None = None,
    ) -> None:
        self.server = server
        self.gateway = gateway
        self.receiver = receiver
        self.executor = executor or CommandExecutor()

    def run_pending(self) -> int:
        """Run all approved jobs for this agent. Returns the number of successful jobs."""
        try:
            jobs = self.server.fetch_remediation_jobs(status="approved")
        except Exception:
            logger.exception("Failed to fetch remediation jobs")
            return 0

        succeeded = 0
        for job in jobs:
            try:
                if self._run_job(job):
                    succeeded += 1
            except Exception as exc:
                logger.exception("Remediation job %s failed", job.get("id"))
                self._report_safe(job, "failed", error_message=str(exc))
        return succeeded

    def _run_job(self, job: dict) -> bool:
        job_id = job["id"]
        script = job.get("script")
        if not script and job.get("template_id"):
            script = self.gateway.get_template(job["template_id"])
        if not script:
            self._report_safe(job, "failed", error_message="Job has no script or template")
            return False

        logger.info("Executing remediation %s (%s)", job_id, job.get("action_title"))
        self.server.update_remediation_status(job_id, "running")

        spec = CommandSpec(
            template_id=job.get("template_id") or "inline_remediation",
            shell=ShellType(job.get("shell") or "powershell"),
            command=script,
            timeout_seconds=settings.command_timeout_seconds,
            requires_elevation=True,
            description=job.get("action_title") or "Remediation",
        )
        result = self.executor.execute(spec)
        output = (result.stdout + result.stderr)[:MAX_REPORT_OUTPUT]

        if result.exit_code == 0:
            self.server.update_remediation_status(
                job_id, "completed", exit_code=result.exit_code, output=output
            )
            policy_id = job.get("policy_id")
            if policy_id:
                # Re-verify: clear the completed marker so the next compliance
                # cycle re-runs this policy's check against the fixed state.
                self.receiver.invalidate_policy(policy_id)
                logger.info("Remediation %s succeeded; policy %s re-check queued", job_id, policy_id)
            return True

        self.server.update_remediation_status(
            job_id,
            "failed",
            exit_code=result.exit_code,
            output=output,
            error_message=f"Remediation exited with code {result.exit_code}",
        )
        return False

    def _report_safe(self, job: dict, status: str, error_message: str | None = None) -> None:
        try:
            self.server.update_remediation_status(job["id"], status, error_message=error_message)
        except Exception:
            logger.exception("Failed to report remediation status for %s", job.get("id"))
