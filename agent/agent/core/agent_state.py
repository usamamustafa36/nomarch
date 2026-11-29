"""Persist agent identity across restarts."""

from __future__ import annotations

import json
from pathlib import Path

from agent.config import settings


def _state_path() -> Path:
    path = Path(settings.cache_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path / "agent_state.json"


def load_agent_state() -> dict | None:
    state_file = _state_path()
    if not state_file.exists():
        return None
    try:
        return json.loads(state_file.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_agent_state(agent_id: str, org_id: str, api_key: str | None = None) -> None:
    _state_path().write_text(
        json.dumps(
            {"agent_id": agent_id, "org_id": org_id, "api_key": api_key},
            indent=2,
        ),
        encoding="utf-8",
    )
