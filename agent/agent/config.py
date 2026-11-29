"""Load agent config from file, env, or CLI."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from pydantic_settings import BaseSettings


def _config_search_paths() -> list[Path]:
    paths: list[Path] = []
    if getattr(sys, "frozen", False):
        paths.append(Path(sys.executable).parent / "agent.json")
    paths.append(Path.cwd() / "agent.json")
    paths.append(Path(os.environ.get("PROGRAMDATA", "C:\\ProgramData")) / "ComplianceAgent" / "agent.json")
    return paths


def _primary_config_path() -> Path:
    """The single path config is written to — always the first search path."""
    return _config_search_paths()[0]


def load_config_file() -> dict:
    for path in _config_search_paths():
        if path.exists():
            # utf-8-sig tolerates a BOM (PowerShell Set-Content -Encoding UTF8
            # writes one) as well as plain UTF-8.
            with open(path, encoding="utf-8-sig") as f:
                return json.load(f)
    return {}


def is_configured() -> bool:
    """Whether a server address has been saved (first-run setup completed)."""
    return bool(load_config_file().get("api_url"))


def save_config_file(updates: dict) -> Path:
    """Merge updates into the on-disk config, writing to the primary path."""
    data = load_config_file()
    data.update({k: v for k, v in updates.items() if v is not None})
    path = _primary_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return path


class AgentSettings(BaseSettings):
    api_url: str = "http://localhost:8000"
    gateway_url: str = "http://localhost:8100"
    gateway_api_key: str = "dev-gateway-key"
    enrollment_token: str = "demo-enrollment-token"
    poll_interval_seconds: int = 30
    recheck_interval_seconds: int = 3600
    command_timeout_seconds: int = 60
    max_output_bytes: int = 524288
    cache_dir: str = ".agent_cache"
    agent_version: str = "0.1.0"

    model_config = {"env_prefix": "AGENT_", "case_sensitive": False}


def get_settings() -> AgentSettings:
    file_data = load_config_file()
    return AgentSettings(**{k: v for k, v in file_data.items() if v is not None})


settings = get_settings()
