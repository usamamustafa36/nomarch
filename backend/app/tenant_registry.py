"""Publish the org → gateway-key map the gateway uses to authenticate callers.

The gateway is a separate, DB-less process, so the backend writes a small
registry file into the shared ``policies/`` volume mapping each org's
``gateway_api_key`` to its ``org_id``. The gateway reads it to (a) reject
unknown keys and (b) know *which* org is calling, so one org can never touch
another's custom policies. Secrets never leave the server; the file is
gitignored and world-unreadable.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile

from sqlalchemy.orm import Session

from app.database import Organization
from app.policy_loader import resolve_policies_dir

logger = logging.getLogger(__name__)

REGISTRY_FILENAME = ".tenants.json"


def registry_path() -> str:
    return str(resolve_policies_dir() / REGISTRY_FILENAME)


def sync_registry(db: Session) -> str:
    """Atomically (re)write the {gateway_api_key: org_id} map for every org."""
    mapping = {
        org.gateway_api_key: org.id
        for org in db.query(Organization).all()
        if org.gateway_api_key
    }
    path = registry_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # Write to a temp file in the same dir, then atomically replace, so the
    # gateway never reads a half-written file.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tenants-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(mapping, f)
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    logger.info("Synced tenant registry: %d orgs -> %s", len(mapping), path)
    return path
