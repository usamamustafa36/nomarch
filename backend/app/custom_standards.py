"""Disk + gateway plumbing for org-owned custom policies.

Cloned and authored checks are stored as real policy YAMLs under
``policies/_custom/`` so the existing agent → gateway ``interpret_policy`` →
template pipeline runs them unchanged. Every custom YAML carries an
``owner_org_id`` key; the loader tags the DB row from it and the backend routes
only ever expose a custom policy to the org that owns it.
"""

from __future__ import annotations

import re
from pathlib import Path

import httpx
import yaml

from app.database import Organization
from app.policy_loader import resolve_policies_dir

CUSTOM_DIRNAME = "_custom"


def custom_dir(org_id: str) -> Path:
    """Each org's custom policies live in their own subdirectory: filesystem
    separation on top of the DB-level owner_org_id scoping."""
    d = resolve_policies_dir() / CUSTOM_DIRNAME / org_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or "check"


def custom_policy_id(org_id: str, base: str) -> str:
    """Deterministic, collision-resistant id for an org's custom policy."""
    return f"custom_{slug(org_id)}__{slug(base)}"


def find_builtin_policy_data(policy_id: str) -> dict | None:
    """Load a shipped policy YAML from disk by id (to clone from)."""
    root = resolve_policies_dir()
    for std_dir in root.iterdir():
        if not std_dir.is_dir() or std_dir.name == "templates" or std_dir.name.startswith("."):
            continue
        for path in std_dir.glob("*.yaml"):
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if data and data.get("id") == policy_id:
                return data
    return None


def write_custom_policy(org_id: str, data: dict) -> Path:
    """Persist an org-owned policy YAML into policies/_custom/<org_id>/."""
    data.setdefault("owner_org_id", org_id)
    path = custom_dir(org_id) / f"{data['id']}.yaml"
    path.write_text(yaml.dump(data, sort_keys=False), encoding="utf-8")
    return path


def delete_custom_policy_file(org_id: str, policy_id: str) -> bool:
    path = custom_dir(org_id) / f"{policy_id}.yaml"
    if path.exists():
        path.unlink()
        return True
    return False


def reload_gateway_catalog(org: Organization) -> bool:
    """Tell the org's gateway to re-scan disk so a new custom policy resolves.

    Best-effort: a gateway that's down or lacks the endpoint doesn't block the
    write — the policy still lands and will resolve after the next reload.
    """
    url = (org.gateway_url or "http://localhost:8100").rstrip("/") + "/v1/reload_catalog"
    headers = {"X-Org-Api-Key": org.gateway_api_key or ""}
    try:
        with httpx.Client(timeout=15.0) as client:
            resp = client.post(url, headers=headers)
            return resp.status_code == 200
    except Exception:
        return False
