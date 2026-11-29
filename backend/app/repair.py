"""Self-healing loop: failing probe scripts are repaired by Gemini automatically.

Cycle: find the latest run per (org, policy) that ended in status "error" →
ask the gateway's /v1/repair_script to fix the probe script → the gateway
validates and redeploys the script and patch-bumps the policy version →
reload_policies() updates the checksum → agents re-run the check on their next
poll. Attempts are budgeted per error signature; after repair_max_attempts the
policy is flagged needs_review for a human.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging

import httpx
from sqlalchemy.orm import Session

from app.audit import audit
from app.config import settings
from app.database import (
    ComplianceRunRecord,
    Organization,
    RepairAttempt,
    SessionLocal,
)
from app.policy_loader import reload_policies

logger = logging.getLogger("uvicorn.error")


def error_signature(policy_id: str, error_text: str) -> str:
    normalized = " ".join((error_text or "").lower().split())[:500]
    return hashlib.sha256(f"{policy_id}:{normalized}".encode()).hexdigest()[:16]


def _failure_context(run: ComplianceRunRecord) -> tuple[str, str, str]:
    """error_message, stdout, stderr of the failing command (best effort)."""
    stdout = stderr = ""
    results = run.execution_results or []
    failing = next(
        (r for r in results if isinstance(r, dict) and r.get("exit_code", 0) != 0),
        results[-1] if results and isinstance(results[-1], dict) else None,
    )
    if failing:
        stdout = failing.get("stdout") or ""
        stderr = failing.get("stderr") or ""
    return run.error_message or "", stdout, stderr


def _latest_error_runs(db: Session, org_id: str) -> list[ComplianceRunRecord]:
    """Latest run per policy for the org, filtered to those that errored."""
    runs = (
        db.query(ComplianceRunRecord)
        .filter(ComplianceRunRecord.org_id == org_id)
        .order_by(ComplianceRunRecord.started_at.desc())
        .limit(500)
        .all()
    )
    latest: dict[str, ComplianceRunRecord] = {}
    for run in runs:
        latest.setdefault(run.policy_id, run)
    return [r for r in latest.values() if r.status == "error"]


async def _call_gateway_repair(org: Organization, payload: dict) -> dict:
    headers = {"X-Org-Api-Key": org.gateway_api_key or ""}
    provider = (org.llm_provider or settings.llm_provider or "gemini").strip().lower()
    env_key = settings.xai_api_key if provider == "grok" else settings.gemini_api_key
    llm_key = org.gemini_api_key or env_key  # column holds the org's LLM key
    headers["X-LLM-Provider"] = provider
    if llm_key:
        headers["X-LLM-Api-Key"] = llm_key
    url = (org.gateway_url or "http://localhost:8100").rstrip("/") + "/v1/repair_script"
    async with httpx.AsyncClient(timeout=330.0) as client:
        response = await client.post(url, json=payload, headers=headers)
        response.raise_for_status()
        return response.json()


async def run_repair_cycle(db: Session | None = None) -> int:
    """One pass over all orgs; returns the number of repair attempts made."""
    owns_session = db is None
    db = db or SessionLocal()
    attempts_made = 0
    try:
        orgs = db.query(Organization).filter(Organization.auto_repair_enabled).all()
        for org in orgs:
            for run in _latest_error_runs(db, org.id):
                error_message, stdout, stderr = _failure_context(run)
                signature = error_signature(run.policy_id, f"{error_message}\n{stderr}")
                history = (
                    db.query(RepairAttempt)
                    .filter(
                        RepairAttempt.org_id == org.id,
                        RepairAttempt.policy_id == run.policy_id,
                        RepairAttempt.error_signature == signature,
                    )
                    .order_by(RepairAttempt.created_at)
                    .all()
                )
                if any(a.status == "needs_review" for a in history):
                    continue
                if (
                    history
                    and history[-1].status == "repaired"
                    and history[-1].created_at >= run.started_at
                ):
                    # Fix already deployed after this run — wait for the agent
                    # to re-run and verify before judging it.
                    continue
                attempt_no = len(history) + 1
                if attempt_no > settings.repair_max_attempts:
                    db.add(
                        RepairAttempt(
                            org_id=org.id,
                            policy_id=run.policy_id,
                            run_id=run.id,
                            error_signature=signature,
                            attempt_no=attempt_no,
                            status="needs_review",
                            detail="Repair budget exhausted — human review required.",
                        )
                    )
                    db.commit()
                    continue

                attempts_made += 1
                payload = {
                    "policy_id": run.policy_id,
                    "error_message": error_message[:2000],
                    "stdout": stdout[:4000],
                    "stderr": stderr[:4000],
                    "attempt": attempt_no,
                }
                try:
                    result = await _call_gateway_repair(org, payload)
                except Exception as exc:  # gateway down, timeout, 5xx
                    logger.warning(
                        "Self-heal: gateway repair call failed for %s: %s",
                        run.policy_id,
                        exc,
                    )
                    db.add(
                        RepairAttempt(
                            org_id=org.id,
                            policy_id=run.policy_id,
                            run_id=run.id,
                            error_signature=signature,
                            attempt_no=attempt_no,
                            status="failed",
                            detail=f"Gateway call failed: {exc}"[:2000],
                        )
                    )
                    db.commit()
                    continue

                if result.get("repaired"):
                    db.add(
                        RepairAttempt(
                            org_id=org.id,
                            policy_id=run.policy_id,
                            run_id=run.id,
                            error_signature=signature,
                            attempt_no=attempt_no,
                            status="repaired",
                            new_version=result.get("new_version"),
                            detail=result.get("notes") or "Script repaired and redeployed.",
                        )
                    )
                    db.commit()
                    audit(
                        db,
                        action="script_repaired",
                        actor="self-heal",
                        org_id=org.id,
                        detail={
                            "policy_id": run.policy_id,
                            "new_version": result.get("new_version"),
                            "attempt": attempt_no,
                        },
                    )
                    # Pick up the bumped version/checksum so assignments change
                    # and agents re-run the check.
                    reload_policies(db)
                    logger.info(
                        "Self-heal: repaired %s for org %s (v%s, attempt %d)",
                        run.policy_id,
                        org.id,
                        result.get("new_version"),
                        attempt_no,
                    )
                else:
                    exhausted = attempt_no >= settings.repair_max_attempts
                    issues = "; ".join(result.get("issues") or []) or "no fix produced"
                    db.add(
                        RepairAttempt(
                            org_id=org.id,
                            policy_id=run.policy_id,
                            run_id=run.id,
                            error_signature=signature,
                            attempt_no=attempt_no,
                            status="needs_review" if exhausted else "failed",
                            detail=issues[:2000],
                        )
                    )
                    db.commit()
                    if exhausted:
                        audit(
                            db,
                            action="repair_needs_review",
                            actor="self-heal",
                            org_id=org.id,
                            detail={"policy_id": run.policy_id, "issues": issues[:500]},
                        )
        return attempts_made
    finally:
        if owns_session:
            db.close()


async def repair_loop() -> None:
    logger.info(
        "Self-healing loop started (every %ss, max %s attempts per error)",
        settings.repair_interval_seconds,
        settings.repair_max_attempts,
    )
    while True:
        try:
            await run_repair_cycle()
        except Exception:
            logger.exception("Self-heal cycle failed")
        await asyncio.sleep(settings.repair_interval_seconds)
