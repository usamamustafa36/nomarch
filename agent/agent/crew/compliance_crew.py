"""Thin CrewAI wrapper for compliance orchestration."""

from __future__ import annotations

from compliance_shared.models import ComplianceRun, PolicyAssignment

from agent.runner import ComplianceRunner


class ComplianceCrew:
    """
    CrewAI-lite orchestration shell.

    Uses a single-agent pattern: the ComplianceRunner handles the workflow
    while CrewAI can be extended for multi-step reasoning when needed.
    """

    def __init__(self, runner: ComplianceRunner) -> None:
        self.runner = runner

    def execute_policy(self, assignment: PolicyAssignment) -> ComplianceRun:
        return self.runner.run_assignment(assignment)

    def execute_all(self) -> list[ComplianceRun]:
        return self.runner.run_all()
