"""Agent-side RemediationRunner tests (execution fully mocked — no pwsh)."""

from __future__ import annotations

from unittest.mock import MagicMock
from uuid import uuid4

from compliance_shared.models import ExecutionResult

from agent.core.remediation import RemediationRunner


def _job(**overrides) -> dict:
    job = {
        "id": "job-1",
        "action_title": "Enable Windows Firewall",
        "policy_id": "firewall_enabled",
        "template_id": "ps_remediate_firewall",
        "script": None,
        "shell": "powershell",
    }
    job.update(overrides)
    return job


def _runner(jobs: list[dict], exit_code: int) -> tuple[RemediationRunner, MagicMock, MagicMock, MagicMock]:
    server = MagicMock()
    server.fetch_remediation_jobs.return_value = jobs
    gateway = MagicMock()
    gateway.get_template.return_value = 'Write-Output "remediated"'
    receiver = MagicMock()
    executor = MagicMock()
    executor.execute.return_value = ExecutionResult(
        command_id=uuid4(), exit_code=exit_code, stdout="ok", stderr=""
    )
    return RemediationRunner(server, gateway, receiver, executor), server, gateway, receiver


def test_successful_job_reports_and_invalidates():
    runner, server, gateway, receiver = _runner([_job()], exit_code=0)

    assert runner.run_pending() == 1

    gateway.get_template.assert_called_once_with("ps_remediate_firewall")
    statuses = [c.args[1] if len(c.args) > 1 else c.kwargs["status"]
                for c in server.update_remediation_status.call_args_list]
    assert statuses == ["running", "completed"]
    receiver.invalidate_policy.assert_called_once_with("firewall_enabled")


def test_failed_job_reports_failed_and_skips_reverify():
    runner, server, _gateway, receiver = _runner([_job()], exit_code=1)

    assert runner.run_pending() == 0

    statuses = [c.args[1] if len(c.args) > 1 else c.kwargs["status"]
                for c in server.update_remediation_status.call_args_list]
    assert statuses == ["running", "failed"]
    receiver.invalidate_policy.assert_not_called()


def test_inline_script_skips_template_fetch():
    runner, _server, gateway, receiver = _runner(
        [_job(script='Write-Output "inline"', template_id=None)], exit_code=0
    )
    assert runner.run_pending() == 1
    gateway.get_template.assert_not_called()
    receiver.invalidate_policy.assert_called_once()


def test_one_bad_job_does_not_block_queue():
    good = _job(id="job-good")
    bad = _job(id="job-bad")
    runner, server, gateway, _receiver = _runner([bad, good], exit_code=0)
    gateway.get_template.side_effect = [RuntimeError("gateway down"), 'Write-Output "ok"']

    assert runner.run_pending() == 1

    failed_reports = [
        c for c in server.update_remediation_status.call_args_list
        if (c.args[1] if len(c.args) > 1 else c.kwargs.get("status")) == "failed"
    ]
    assert len(failed_reports) == 1
