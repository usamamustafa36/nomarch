"""Read the org → gateway-key map the backend publishes.

The gateway is DB-less, so it authenticates callers against a small JSON file
(``policies/.tenants.json``) written by the backend. Given a caller's
``X-Org-Api-Key`` we resolve *which* org they are — that identity is what scopes
every request to that org's own (plus shared built-in) policies.

If the file is absent (pure dev, no provisioning yet) the gateway falls back to
the legacy single shared key so local development keeps working.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

REGISTRY_FILENAME = ".tenants.json"


class TenantRegistry:
    def __init__(self, policies_dir: str | Path) -> None:
        self._path = Path(policies_dir) / REGISTRY_FILENAME
        self._mtime: float | None = None
        self._map: dict[str, str] = {}

    def _refresh(self) -> None:
        """Reload the map only when the file changes (cheap mtime check)."""
        try:
            mtime = self._path.stat().st_mtime
        except OSError:
            self._mtime = None
            self._map = {}
            return
        if mtime != self._mtime:
            try:
                self._map = json.loads(self._path.read_text(encoding="utf-8"))
                self._mtime = mtime
                logger.info("Loaded tenant registry: %d orgs", len(self._map))
            except (OSError, ValueError):
                self._map = {}

    def has_registry(self) -> bool:
        self._refresh()
        return self._path.exists() and bool(self._map)

    def resolve(self, api_key: str) -> str | None:
        """Return the org_id owning this gateway key, or None if unknown."""
        self._refresh()
        if not api_key:
            return None
        return self._map.get(api_key)
