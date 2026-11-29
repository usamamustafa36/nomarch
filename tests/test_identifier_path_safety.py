"""Strict identifier and path-containment tests (Brief Part VII §3).

Covers slash, backslash, "..", wildcard, Unicode/control, case-collision,
symlink/reparse-point, and concurrent-write cases.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "shared"))

from compliance_shared.identifiers import (  # noqa: E402
    InvalidIdentifier,
    PathEscape,
    is_valid_identifier,
    safe_join,
    validate_identifier,
)

TRAVERSAL = [
    "../etc/passwd", "../../../../etc/shadow", "..", ".", "./x", "a/../../b",
    "..\\..\\windows\\system32", "a\\b", "/etc/passwd", "C:/Windows",
]
GLOB = ["*", "?", "iso*", "[a-z]", "pol{1,2}", "**", "iso27001_*"]
UNICODE = [
    "pol\u200bicy", "pol\u202eicy", "\ufeffpolicy", "ﬁrewall", "ｐolicy",
    "poliсy",  # Cyrillic es
]
CONTROL = ["pol\x00icy", "pol\nicy", "pol\ticy", "pol\ricy", "\x1b[31m"]
CASE = ["ISO27001", "Iso27001", "POLICY_ID"]
SHELL = ["a;b", "a|b", "a`b", "a$b", "a&b", "a b", "a'b", 'a"b']


@pytest.mark.parametrize("bad", TRAVERSAL + GLOB + UNICODE + CONTROL + CASE + SHELL)
def test_dangerous_identifiers_are_rejected(bad: str) -> None:
    with pytest.raises(InvalidIdentifier):
        validate_identifier(bad)
    assert not is_valid_identifier(bad)


@pytest.mark.parametrize(
    "good",
    ["iso27001_firewall_enabled", "nist_defender_antivirus", "a", "a1", "x_9_y", "a" * 64],
)
def test_legitimate_identifiers_are_accepted(good: str) -> None:
    assert validate_identifier(good) == good


def test_length_bound_enforced() -> None:
    with pytest.raises(InvalidIdentifier):
        validate_identifier("a" * 65)


def test_empty_and_non_string_rejected() -> None:
    for bad in ["", None, 123, b"abc", []]:
        assert not is_valid_identifier(bad)


# --------------------------------------------------------------------------
# Path containment
# --------------------------------------------------------------------------

def test_safe_join_stays_inside_base(tmp_path: Path) -> None:
    (tmp_path / "iso27001").mkdir()
    target = tmp_path / "iso27001" / "firewall.yaml"
    target.write_text("id: firewall")
    got = safe_join(tmp_path, "iso27001", "firewall", suffix=".yaml")
    assert got == target.resolve()


@pytest.mark.parametrize("bad", TRAVERSAL + GLOB)
def test_safe_join_refuses_dangerous_components(tmp_path: Path, bad: str) -> None:
    with pytest.raises((InvalidIdentifier, PathEscape)):
        safe_join(tmp_path, bad, suffix=".yaml")


def test_symlink_escape_is_blocked(tmp_path: Path) -> None:
    """A symlink out of the base must not be followed into the outside world."""
    outside = tmp_path.parent / "outside_secret"
    outside.mkdir(exist_ok=True)
    (outside / "stolen.yaml").write_text("secret")

    base = tmp_path / "policies"
    base.mkdir()
    link = base / "escape"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable in this environment")

    with pytest.raises(PathEscape):
        safe_join(base, "escape", "stolen", suffix=".yaml")


def test_case_collision_cannot_reach_a_different_file(tmp_path: Path) -> None:
    """Uppercase is rejected outright, so case-insensitive FS collisions can't occur."""
    with pytest.raises(InvalidIdentifier):
        safe_join(tmp_path, "Firewall", suffix=".yaml")


def test_concurrent_validation_is_thread_safe() -> None:
    """The validator holds no shared mutable state."""
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            for _ in range(400):
                assert validate_identifier("iso27001_firewall_enabled")
                assert not is_valid_identifier("../../etc/passwd")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors
