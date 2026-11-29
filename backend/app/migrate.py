"""Run Alembic migrations at startup so schema changes never need a DB recreate.

- Fresh DB  -> `upgrade head` builds every table from the baseline migration.
- Existing DB already at some revision -> `upgrade head` applies what's new.
- Existing DB that predates Alembic (built by create_all, no alembic_version)
  -> `stamp head` adopts it in place, assuming it already matches the baseline
  (true for any DB recreated at/after the Alembic rollout).
"""

from __future__ import annotations

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect

from app.config import settings
from app.database import engine

logger = logging.getLogger("uvicorn.error")

REPO_ROOT = Path(__file__).resolve().parents[2]


def _config() -> Config:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", settings.database_url)
    return cfg


def apply_migrations() -> None:
    cfg = _config()
    tables = set(inspect(engine).get_table_names())
    if tables and "alembic_version" not in tables:
        logger.info("Adopting pre-Alembic database — stamping head")
        command.stamp(cfg, "head")
    else:
        command.upgrade(cfg, "head")
