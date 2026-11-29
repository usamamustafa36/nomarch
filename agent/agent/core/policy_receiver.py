"""Pull, cache, and track policy assignments from control plane."""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

import httpx
from croniter import croniter

from compliance_shared.models import PolicyAssignment
from compliance_shared.timeutil import utcnow

from agent.config import settings

logger = logging.getLogger(__name__)


class PolicyReceiver:
    def __init__(
        self,
        api_url: str,
        org_id: str,
        agent_id: str,
        cache_dir: str | None = None,
        api_key: str | None = None,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.org_id = org_id
        self.agent_id = agent_id
        self.api_key = api_key
        self.cache_path = Path(cache_dir or settings.cache_dir)
        self.cache_path.mkdir(parents=True, exist_ok=True)
        self.db_path = self.cache_path / "cache.db"
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS assignments (
                    id TEXT PRIMARY KEY,
                    data TEXT NOT NULL,
                    synced_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS completed_runs (
                    assignment_key TEXT PRIMARY KEY,
                    assignment_id TEXT NOT NULL,
                    policy_id TEXT NOT NULL,
                    checksum TEXT NOT NULL,
                    run_id TEXT,
                    completed_at TEXT NOT NULL
                )
                """
            )

    def sync(self) -> list[PolicyAssignment]:
        url = f"{self.api_url}/v1/orgs/{self.org_id}/agents/{self.agent_id}/assignments"
        headers = {"X-Api-Key": self.api_key} if self.api_key else {}
        try:
            with httpx.Client(timeout=30.0) as client:
                resp = client.get(url, headers=headers)
                resp.raise_for_status()
                assignments = [PolicyAssignment.model_validate(a) for a in resp.json()]
                self._cache_assignments(assignments)
                return assignments
        except Exception:
            return self._load_cached()

    def get_pending(self, assignments: list[PolicyAssignment]) -> list[PolicyAssignment]:
        """Return assignments that are new, updated, or due for a scheduled re-check."""
        pending: list[PolicyAssignment] = []
        now = utcnow()
        for a in assignments:
            key = self._assignment_key(a)
            completed_at = self._completed_at(key, a.checksum)
            if completed_at is None:
                pending.append(a)
            elif now >= self._next_due(completed_at, a.schedule_cron):
                logger.info("Policy %s due for scheduled re-check", a.policy_id)
                pending.append(a)
        return pending

    @staticmethod
    def _next_due(completed_at: datetime, schedule_cron: str | None) -> datetime:
        if schedule_cron:
            try:
                return croniter(schedule_cron, completed_at).get_next(datetime)
            except (ValueError, KeyError) as exc:
                logger.warning("Invalid schedule_cron %r (%s); using interval", schedule_cron, exc)
        return completed_at + timedelta(seconds=settings.recheck_interval_seconds)

    def mark_completed(self, assignment: PolicyAssignment, run_id: str) -> None:
        key = self._assignment_key(assignment)
        now = utcnow().isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO completed_runs
                (assignment_key, assignment_id, policy_id, checksum, run_id, completed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (key, str(assignment.id), assignment.policy_id, assignment.checksum, run_id, now),
            )

    def invalidate_policy(self, policy_id: str) -> None:
        """Force the next sync to re-run this policy (e.g. after remediation)."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM completed_runs WHERE policy_id = ?", (policy_id,))

    @staticmethod
    def _assignment_key(assignment: PolicyAssignment) -> str:
        return f"{assignment.policy_id}:{assignment.policy_version}:{assignment.checksum}"

    def _completed_at(self, key: str, checksum: str) -> datetime | None:
        """Return when this assignment version last completed, or None if never."""
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT checksum, completed_at FROM completed_runs WHERE assignment_key = ?",
                (key,),
            ).fetchone()
        if row is None or row[0] != checksum:
            return None
        try:
            return datetime.fromisoformat(row[1])
        except (TypeError, ValueError):
            return None

    def _cache_assignments(self, assignments: list[PolicyAssignment]) -> None:
        now = utcnow().isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM assignments")
            for a in assignments:
                conn.execute(
                    "INSERT INTO assignments (id, data, synced_at) VALUES (?, ?, ?)",
                    (str(a.id), a.model_dump_json(), now),
                )

    def _load_cached(self) -> list[PolicyAssignment]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute("SELECT data FROM assignments").fetchall()
        return [PolicyAssignment.model_validate_json(r[0]) for r in rows]
