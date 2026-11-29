"""Unified admission gate (Brief Part II §9, §11, §12).

One entry point that every generated or LLM-repaired script must pass before it
can be promoted. It composes the two gates:

  1. AST admission (`ast_validator.admit`) — AUTHORITATIVE. Parses with the
     official PowerShell parser and performs positive, allowlist-based admission.
  2. The legacy lexical validator — SHADOW MODE ONLY. It is recorded for
     baseline comparison but does NOT block.

Why the lexical gate does not block (Brief Part II §11: "retain the current
lexical validator only as an experimental baseline"). Measured on an identical
corpus (research_v2/results/):

    lexical : 2/16 attacks rejected, 2/6 benign falsely rejected
    AST     : 16/16 attacks rejected, 0/6 benign falsely rejected

Composing them with AND reintroduced both false positives — it rejected a probe
whose *comment* read "# never call Invoke-Expression" — while adding no security,
since AST already rejects a strict superset of what the lexical gate catches.
Gating on a regex that cannot distinguish code from prose costs benign utility
for nothing.

AST ERROR blocks promotion exactly like REJECT, so a missing PowerShell host
fails closed rather than degrading to the gate that admits
`netsh advfirewall set allprofiles state off`.

`REQUIRE_AST_ADMISSION` (default "true") may be set to "false" ONLY for offline
development on a host without PowerShell. It is validated at startup in
production by `backend/app/config.py`.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass

from gateway.ast_validator import Verdict, admit, is_available
from gateway.ps_validator import validate_powershell

logger = logging.getLogger(__name__)

__all__ = ["AdmissionDecision", "admit_script", "ast_required"]


def ast_required() -> bool:
    return os.environ.get("REQUIRE_AST_ADMISSION", "true").strip().lower() != "false"


@dataclass(frozen=True)
class AdmissionDecision:
    accepted: bool
    issues: tuple[str, ...] = ()
    lexical_issues: tuple[str, ...] = ()   # shadow-mode telemetry; never blocks
    ast_verdict: str = "SKIPPED"
    ast_rules: tuple[str, ...] = ()

    @property
    def lexical_disagreed(self) -> bool:
        """True when the baseline would have differed — useful telemetry."""
        return bool(self.lexical_issues) != (not self.accepted)

    def __str__(self) -> str:
        return "ACCEPT" if self.accepted else "REJECT: " + "; ".join(self.issues)


def admit_script(
    script: str, *, context: str = "", profile: str = "probe"
) -> AdmissionDecision:
    """Run every admission layer. Accept only if all of them accept.

    `profile` selects the AST ruleset: "probe" (read-only) or "remediation".
    Remediation additionally requires the separate approval/canary workflow of
    Brief Part II §16 — this gate is necessary, not sufficient.
    """
    # The lexical gate encodes read-only assumptions, so it only applies to probes.
    lexical = tuple(validate_powershell(script)) if profile == "probe" else ()

    if not ast_required():
        if lexical:
            return AdmissionDecision(False, lexical, lexical, "SKIPPED")
        logger.warning(
            "REQUIRE_AST_ADMISSION=false — %s admitted on the lexical gate alone. "
            "That gate admits bare native commands; never use this in production.",
            context or "script",
        )
        return AdmissionDecision(True, (), (), "SKIPPED")

    if not is_available():
        msg = (
            "AST admission unavailable (no PowerShell host) — failing closed. "
            "Install pwsh or set PWSH_PATH."
        )
        logger.error("%s %s", context, msg)
        return AdmissionDecision(False, (msg,), lexical, "ERROR", ("AST000",))

    result = admit(script, profile=profile)
    ast_issues = tuple(str(f) for f in result.findings)

    if result.verdict.blocks_promotion:
        return AdmissionDecision(False, ast_issues, lexical, result.verdict.value, result.rules)

    if lexical:
        # Shadow disagreement: AST admitted, the baseline would have refused.
        # Recorded, not enforced — see the module docstring.
        logger.info(
            "%s admitted by AST; legacy lexical gate would have rejected: %s",
            context or "script", "; ".join(lexical),
        )
    return AdmissionDecision(True, (), lexical, result.verdict.value, result.rules)
