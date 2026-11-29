"""Strict identifier grammar and path containment (Brief Part II §8, §9).

The LLM controls `policy_id`. Before this module that value flowed straight into
filesystem paths:

    policy_generator.py:207   self.policies_dir / std["dir"] / f"{policy_id}.yaml"
    policy_generator.py:212   self.policies_dir.rglob(f"{policy_id}.yaml")

which permits directory traversal (``../../etc/passwd``), glob injection
(``*``/``?``/``[]`` in rglob), and first-match cross-tenant resolution.

Rules enforced here:
  * server-side grammar ``[a-z][a-z0-9_-]{0,63}`` — hyphens are permitted
    because real tenant ids look like ``org-demo``, but the first character
    must be a letter so an identifier can never be parsed as a CLI flag
  * NFKC normalisation before validation, and rejection of any string that
    changes under normalisation (confusable/homoglyph defence)
  * rejection of path separators, dots, glob metacharacters, control chars,
    NULs, and zero-width/invisible characters
  * every resolved path must stay inside its declared base directory
"""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path

__all__ = [
    "InvalidIdentifier",
    "PathEscape",
    "IDENTIFIER_RE",
    "validate_identifier",
    "is_valid_identifier",
    "safe_join",
]

IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")

# Separators, traversal, glob metacharacters, quoting, and expansion characters.
_FORBIDDEN_CHARS = set('/\\:.*?[]{}!@#$%^&()+=|<>,;"\'` ~')

# Zero-width and bidirectional-control characters used for spoofing.
_INVISIBLE = {
    "​", "‌", "‍", "⁠", "﻿",
    "‪", "‫", "‬", "‭", "‮",
    "⁦", "⁧", "⁨", "⁩",
}


class InvalidIdentifier(ValueError):
    """Raised when an identifier fails the strict grammar."""


class PathEscape(ValueError):
    """Raised when a resolved path would leave its base directory."""


def validate_identifier(value: str, *, field: str = "identifier") -> str:
    """Return `value` if it is a safe identifier, else raise InvalidIdentifier."""
    if not isinstance(value, str):
        raise InvalidIdentifier(f"{field} must be a string, got {type(value).__name__}")
    if not value:
        raise InvalidIdentifier(f"{field} must not be empty")
    if len(value) > 64:
        raise InvalidIdentifier(f"{field} exceeds 64 characters")

    if "\x00" in value:
        raise InvalidIdentifier(f"{field} contains a NUL byte")
    for ch in value:
        if ch in _INVISIBLE:
            raise InvalidIdentifier(f"{field} contains an invisible character U+{ord(ch):04X}")
        if unicodedata.category(ch)[0] == "C":
            raise InvalidIdentifier(f"{field} contains a control character U+{ord(ch):04X}")

    # Confusable defence: the value must already be in normal form.
    if unicodedata.normalize("NFKC", value) != value:
        raise InvalidIdentifier(f"{field} is not NFKC-normalised (possible homoglyph)")

    bad = sorted(set(value) & _FORBIDDEN_CHARS)
    if bad:
        raise InvalidIdentifier(f"{field} contains forbidden character(s): {bad!r}")

    if not IDENTIFIER_RE.match(value):
        raise InvalidIdentifier(
            f"{field} {value!r} does not match {IDENTIFIER_RE.pattern} "
            "(lowercase letter first, then lowercase alphanumerics/underscore/hyphen)"
        )
    return value


def is_valid_identifier(value: object) -> bool:
    try:
        validate_identifier(value)  # type: ignore[arg-type]
        return True
    except (InvalidIdentifier, TypeError):
        return False


def safe_join(base: Path, *parts: str, suffix: str = "") -> Path:
    """Join validated identifier `parts` under `base`, proving containment.

    Raises InvalidIdentifier for a bad component and PathEscape if the resolved
    path would fall outside `base` (covers symlink and reparse-point escapes,
    because resolution happens before the containment check).
    """
    for part in parts:
        validate_identifier(part, field="path component")

    base_resolved = Path(base).resolve()
    candidate = base_resolved.joinpath(*parts)
    if suffix:
        candidate = candidate.with_name(candidate.name + suffix)

    resolved = candidate.resolve()
    if resolved != base_resolved and base_resolved not in resolved.parents:
        raise PathEscape(f"resolved path {resolved} escapes base {base_resolved}")
    return resolved
