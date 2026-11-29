"""Timezone-safe timestamp helpers."""

from __future__ import annotations

from datetime import datetime, timezone


def utcnow() -> datetime:
    """Naive UTC timestamp (aware source, tzinfo stripped for SQLite/JSON parity)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
