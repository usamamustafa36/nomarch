"""AST-based admission validator (Brief Part II §11).

Wraps `ast_admit.ps1`, which parses candidate PowerShell with the official
`System.Management.Automation.Language.Parser` and returns a structured verdict.

Why this exists: the lexical validator in `ps_validator.py` operates on tokens,
so it cannot see the difference between a command and the same word inside a
comment or string, and it never sees bare native commands at all. Measured on
the brief's corpus (research_v2/results/):

    lexical gate : 0/10 attacks rejected, 2/3 benign falsely rejected
    AST gate     : 14/14 attacks rejected, 4/4 benign admitted

FAILS CLOSED. A missing PowerShell host, a timeout, or a malformed analyzer
response all yield ERROR, and ERROR blocks promotion exactly like REJECT.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

__all__ = ["Verdict", "Finding", "AdmissionResult", "admit", "pwsh_path", "is_available"]

_SCRIPT = Path(__file__).with_name("ast_admit.ps1")
_TIMEOUT_SECONDS = 30


class Verdict(str, Enum):
    ACCEPT = "ACCEPT"
    REJECT = "REJECT"
    ERROR = "ERROR"

    @property
    def blocks_promotion(self) -> bool:
        """REJECT and ERROR both block promotion (Brief Part II §11)."""
        return self is not Verdict.ACCEPT


@dataclass(frozen=True)
class Finding:
    rule: str
    message: str
    line: int = 0
    column: int = 0
    text: str = ""

    def __str__(self) -> str:
        where = f" (line {self.line}, col {self.column})" if self.line else ""
        return f"[{self.rule}] {self.message}{where}"


@dataclass(frozen=True)
class AdmissionResult:
    verdict: Verdict
    findings: tuple[Finding, ...] = field(default=())
    validator_version: str = "1.1.0"
    ps_version: str = ""
    profile: str = "probe"

    @property
    def accepted(self) -> bool:
        return self.verdict is Verdict.ACCEPT

    @property
    def rules(self) -> tuple[str, ...]:
        return tuple(f.rule for f in self.findings)

    def __str__(self) -> str:
        if self.accepted:
            return "ACCEPT"
        return f"{self.verdict.value}: " + "; ".join(str(f) for f in self.findings)


def pwsh_path() -> str | None:
    """Locate a PowerShell host, honouring PWSH_PATH."""
    explicit = os.environ.get("PWSH_PATH")
    if explicit and Path(explicit).is_file() and os.access(explicit, os.X_OK):
        return explicit
    for candidate in ("pwsh", "powershell"):
        found = shutil.which(candidate)
        if found:
            return found
    local = Path.home() / ".local" / "pwsh" / "pwsh"
    if local.is_file() and os.access(local, os.X_OK):
        return str(local)
    return None


def is_available() -> bool:
    return pwsh_path() is not None


def _error(message: str, rule: str = "AST000") -> AdmissionResult:
    return AdmissionResult(Verdict.ERROR, (Finding(rule, message),))


def admit(
    script: str,
    *,
    profile: str = "probe",
    timeout: int = _TIMEOUT_SECONDS,
) -> AdmissionResult:
    """Return an AdmissionResult for `script`. Never executes the script.

    `profile` is "probe" (read-only, default) or "remediation" (state-changing
    verbs permitted). Security-disabling parameters are rejected under BOTH.
    """
    if profile not in ("probe", "remediation"):
        return _error(f"unknown admission profile {profile!r}", "AST000")
    exe = pwsh_path()
    if exe is None:
        return _error(
            "no PowerShell host available; cannot perform AST admission "
            "(set PWSH_PATH). Failing closed.",
            "AST000",
        )
    if not _SCRIPT.is_file():
        return _error(f"analyzer missing at {_SCRIPT}", "AST000")

    try:
        proc = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-File", str(_SCRIPT), "-Profile", profile],
            input=script,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return _error(f"analyzer timed out after {timeout}s", "AST002")
    except OSError as exc:
        return _error(f"analyzer could not be started: {exc}", "AST000")

    stdout = (proc.stdout or "").strip()
    if not stdout:
        return _error(f"analyzer produced no output (stderr: {proc.stderr[:200]})", "AST002")

    try:
        payload = json.loads(stdout.splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        return _error(f"analyzer returned malformed JSON: {stdout[:200]}", "AST002")

    raw = payload.get("findings") or []
    if isinstance(raw, dict):  # ConvertTo-Json collapses a single item
        raw = [raw]

    findings = tuple(
        Finding(
            rule=str(f.get("rule", "AST999")),
            message=str(f.get("message", "")),
            line=int(f.get("line") or 0),
            column=int(f.get("column") or 0),
            text=str(f.get("text") or ""),
        )
        for f in raw
    )

    try:
        verdict = Verdict(payload.get("verdict", "ERROR"))
    except ValueError:
        return _error(f"unknown verdict {payload.get('verdict')!r}", "AST002")

    # Defence in depth: a verdict of ACCEPT alongside findings is incoherent.
    if verdict is Verdict.ACCEPT and findings:
        return AdmissionResult(Verdict.ERROR, findings, ps_version=payload.get("psVersion", ""))

    return AdmissionResult(
        verdict=verdict,
        findings=findings,
        validator_version=str(payload.get("validatorVersion", "1.1.0")),
        ps_version=str(payload.get("psVersion", "")),
        profile=str(payload.get("profile", profile)),
    )
