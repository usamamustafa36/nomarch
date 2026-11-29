"""PolicyReceiver drift re-check scheduling tests."""

from __future__ import annotations

import sqlite3
from uuid import uuid4

import pytest

from compliance_shared.models import PolicyAssignment

from agent.core.policy_receiver import PolicyReceiver


@pytest.fixture
def receiver(tmp_path) -> PolicyReceiver:
    return PolicyReceiver(
        api_url="http://localhost:9",
        org_id="org-demo",
        agent_id="agent-1",
        cache_dir=str(tmp_path),
    )


def _assignment(schedule_cron: str | None = "0 2 * * *") -> PolicyAssignment:
    return PolicyAssignment(
        id=uuid4(),
        org_id="org-demo",
        agent_id="agent-1",
        policy_id="firewall_enabled",
        policy_version="1.0.0",
        policy_name="Firewall",
        policy_description="",
        checksum="abc123",
        schedule_cron=schedule_cron,
    )


def _backdate(receiver: PolicyReceiver, days: int) -> None:
    with sqlite3.connect(receiver.db_path) as conn:
        conn.execute(
            "UPDATE completed_runs SET completed_at = datetime('now', ?)",
            (f"-{days} days",),
        )


def test_new_assignment_is_pending(receiver):
    assert receiver.get_pending([_assignment()]) != []


def test_completed_assignment_not_pending(receiver):
    a = _assignment()
    receiver.mark_completed(a, "run-1")
    assert receiver.get_pending([a]) == []


def test_changed_checksum_is_pending(receiver):
    a = _assignment()
    receiver.mark_completed(a, "run-1")
    changed = _assignment()
    changed.checksum = "different"
    assert receiver.get_pending([changed]) != []


def test_due_per_cron_is_pending_again(receiver):
    a = _assignment(schedule_cron="0 2 * * *")  # daily
    receiver.mark_completed(a, "run-1")
    _backdate(receiver, days=2)
    assert receiver.get_pending([a]) != []


def test_invalid_cron_falls_back_to_interval(receiver):
    a = _assignment(schedule_cron="not a cron")
    receiver.mark_completed(a, "run-1")
    # Not yet due (interval default 3600s)
    assert receiver.get_pending([a]) == []
    _backdate(receiver, days=1)
    assert receiver.get_pending([a]) != []


def test_invalidate_policy_makes_pending_immediately(receiver):
    a = _assignment()
    receiver.mark_completed(a, "run-1")
    assert receiver.get_pending([a]) == []
    receiver.invalidate_policy(a.policy_id)
    assert receiver.get_pending([a]) != []
