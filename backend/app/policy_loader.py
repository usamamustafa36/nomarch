"""Reload policy definitions from disk into the database."""

from __future__ import annotations

import hashlib
from pathlib import Path

import yaml
from sqlalchemy.orm import Session

from app.config import settings
from app.database import PolicyDefinition


def _checksum(data: dict) -> str:
    content = yaml.dump(data, sort_keys=True)
    return hashlib.sha256(content.encode()).hexdigest()[:16]


def load_policies_from_disk(policies_dir: Path) -> list[dict]:
    """Load policy YAMLs from every standard directory (iso27001/, nist/, ...).

    Every subdirectory of policies/ except templates/ holds policies for one
    compliance standard.
    """
    policies = []
    if not policies_dir.exists():
        return policies
    for std_dir in sorted(policies_dir.iterdir()):
        if not std_dir.is_dir() or std_dir.name.startswith(".") or std_dir.name == "templates":
            continue
        if std_dir.name == "_custom":
            # Org-owned policies are nested one level deeper: _custom/<org_id>/*.yaml
            paths = sorted(std_dir.glob("*/*.yaml"))
        else:
            paths = sorted(std_dir.glob("*.yaml"))
        for path in paths:
            with open(path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
                if data:
                    policies.append(data)
    return policies


def resolve_policies_dir() -> Path:
    policies_dir = Path(settings.policies_dir)
    if not policies_dir.is_absolute():
        policies_dir = Path(__file__).resolve().parents[2] / policies_dir
    return policies_dir


def reload_policies(db: Session) -> dict:
    """Scan every standard directory under policies/ and upsert into DB."""
    policies_dir = resolve_policies_dir()
    loaded = load_policies_from_disk(policies_dir)
    created = updated = 0

    for data in loaded:
        policy_id = data["id"]
        checksum = _checksum(data)
        existing = db.query(PolicyDefinition).filter(PolicyDefinition.id == policy_id).first()

        if existing:
            existing.name = data["name"]
            existing.description = data.get("description", "")
            existing.standard = data.get("standard", "ISO27001")
            existing.control_ids = data.get("control_ids", [])
            existing.version = data.get("version", "1.0.0")
            existing.shell_preference = data.get("shell_preference", "auto")
            existing.schedule_cron = data.get("schedule_cron")
            existing.criteria = data.get("criteria", {})
            existing.checksum = checksum
            existing.owner_org_id = data.get("owner_org_id")
            updated += 1
        else:
            db.add(
                PolicyDefinition(
                    id=policy_id,
                    name=data["name"],
                    description=data.get("description", ""),
                    standard=data.get("standard", "ISO27001"),
                    control_ids=data.get("control_ids", []),
                    version=data.get("version", "1.0.0"),
                    shell_preference=data.get("shell_preference", "auto"),
                    schedule_cron=data.get("schedule_cron"),
                    criteria=data.get("criteria", {}),
                    checksum=checksum,
                    owner_org_id=data.get("owner_org_id"),
                )
            )
            created += 1

    db.commit()
    return {
        "policies_dir": str(policies_dir),
        "total": len(loaded),
        "created": created,
        "updated": updated,
        "policy_ids": [p["id"] for p in loaded],
    }
