"""Append-only audit trail helper."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.database import AuditLog


def audit(
    db: Session,
    *,
    action: str,
    actor: str = "system",
    org_id: str | None = None,
    detail: dict | None = None,
    commit: bool = True,
) -> None:
    db.add(AuditLog(org_id=org_id, actor=actor, action=action, detail=detail or {}))
    if commit:
        db.commit()
