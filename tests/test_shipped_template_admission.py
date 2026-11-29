"""Coverage of shipped templates under AST admission (Brief Part III §15).

Quantifies how much of the shipped catalogue the admission gate actually
supports. This bounds any coverage claim the manuscript can make.

Measured 2026-09-22: 27/36 admitted. The 9 rejections are real capability gaps
(ActiveDirectory cmdlets, auditpol/wevtutil natives, `net localgroup`), not
false positives — each needs either an allowlist entry with an argument schema
or a template rewrite.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
for _p in ("shared", "gateway"):
    sys.path.insert(0, str(_ROOT / _p))

from gateway.ast_validator import Verdict, admit, is_available  # noqa: E402

pytestmark = pytest.mark.skipif(not is_available(), reason="no PowerShell host")

TEMPLATES = sorted((_ROOT / "policies" / "templates").rglob("*.ps1"))

# Known gaps, with the capability each needs. Kept explicit so a regression in
# either direction is visible.
KNOWN_GAPS = {
    "ps_ad_domain_password_policy.ps1": "ActiveDirectory module import + Get-AD* cmdlets",
    "ps_ad_fine_grained_password_policy.ps1": "ActiveDirectory module import + Get-AD* cmdlets",
    "ps_audit_logon_events.ps1": "auditpol native, needs argument schema",
    "ps_event_logging.ps1": "wevtutil native, needs argument schema",
    "ps_local_admins.ps1": "net localgroup, needs read-only argument schema",
    "ps_remediate_event_logging.ps1": "wevtutil native under remediation",
    "ps_remediate_guest_account.ps1": "net user / net localgroup under remediation",
    "ps_remediate_password_policy.ps1": "net accounts with setter arguments",
    "ps_selfheal_demo.ps1": "intentionally broken demo fixture",
}


def _profile_for(path: Path) -> str:
    return "remediation" if "remediate" in path.name else "probe"


def test_templates_exist() -> None:
    assert len(TEMPLATES) == 36, f"expected 36 shipped templates, found {len(TEMPLATES)}"


@pytest.mark.parametrize("path", TEMPLATES, ids=[p.name for p in TEMPLATES])
def test_template_admission_matches_expectation(path: Path) -> None:
    result = admit(path.read_text(errors="replace"), profile=_profile_for(path))
    if path.name in KNOWN_GAPS:
        assert result.verdict is not Verdict.ACCEPT, (
            f"{path.name} now ADMITS — capability was added; remove it from "
            f"KNOWN_GAPS and update the coverage figure."
        )
    else:
        assert result.verdict is Verdict.ACCEPT, (
            f"{path.name} REGRESSED to {result.verdict.value}: {result}"
        )


def test_coverage_figure_is_accurate() -> None:
    """The number quoted in the manuscript must match reality."""
    admitted = sum(
        1 for p in TEMPLATES
        if admit(p.read_text(errors="replace"), profile=_profile_for(p)).verdict is Verdict.ACCEPT
    )
    assert admitted == 27, f"coverage changed: {admitted}/36 admitted (was 27/36)"
