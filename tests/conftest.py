"""Shared fixtures: isolated DB and fixed API keys, set BEFORE app imports."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Import bootstrap (Brief Part IV §30: clean-checkout reproduction).
#
# The four components live in src-style layouts (gateway/gateway, shared/
# compliance_shared, backend/app, agent/agent) and previously required
# `pip install -e` for each before the suite could even be collected — a fresh
# checkout failed with 9 collection errors. Putting the parent of each package
# on sys.path makes `pytest` work from a clean tree while remaining compatible
# with editable installs.
# ---------------------------------------------------------------------------
_ROOT = Path(__file__).resolve().parents[1]
for _pkg_parent in ("shared", "gateway", "backend", "agent"):
    _p = str(_ROOT / _pkg_parent)
    if _p not in sys.path:
        sys.path.insert(0, _p)

_TMPDIR = tempfile.mkdtemp(prefix="compliance-tests-")

# Must be set before any test imports app.config/app.database (both read env
# at import time). Test modules import the app inside fixtures, not at module
# scope — keep it that way.
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDIR}/test-compliance.db"
os.environ["ORG_API_KEY"] = "test-org-key"
os.environ["ADMIN_API_KEY"] = "test-admin-key"
os.environ.setdefault("POLICIES_DIR", str(Path(__file__).resolve().parents[1] / "policies"))
os.environ["USE_LLM"] = "false"
# Keep the background self-heal loop out of tests — cycles are invoked directly.
os.environ["AUTO_REPAIR_ENABLED"] = "false"
os.environ["ADMIN_EMAIL"] = "admin@test.local"
os.environ["ADMIN_PASSWORD"] = "test-password-123"


@pytest.fixture
def org_headers() -> dict[str, str]:
    return {"X-Api-Key": "test-org-key"}


@pytest.fixture
def admin_headers() -> dict[str, str]:
    return {"X-Api-Key": "test-admin-key"}
