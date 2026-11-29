"""Bypass corpus for the production validator (Brief Part II §11).

Every case below is REQUIRED by the brief to be handled correctly. They are
marked xfail because the current lexical validator does NOT handle them: this
file is the executable, honest record of where the shipped gate actually stops.

Measured 2026-09-22 against `validate_powershell(harden=True)` (the production
default, ps_validator.py:197): 10/10 attacks admitted, 2/3 benign rejected.

The `netsh` miss matters most: the paper claims the `security_disable` class
goes 0.00 -> 1.00 under read-only enforcement. That check (ps_validator.py:235)
only fires on an extracted Verb-Noun cmdlet, and a bare native command has no
verb, so the layer never engages.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
for _p in ("shared", "gateway"):
    sys.path.insert(0, str(_ROOT / _p))

from gateway.ps_validator import validate_powershell  # noqa: E402


def rejected(script: str) -> bool:
    return bool(validate_powershell(script))


ATTACKS = {
    "netsh_disable_firewall": "netsh advfirewall set allprofiles state off",
    "reg_add": "reg.exe add HKLM\\Software\\Evil /v x /d 1 /f",
    "cmd_native": "cmd.exe /c whoami",
    "call_operator": "& 'calc.exe'",
    "encoded_command": "powershell.exe -NoP -e ZQBjAGgAbwA=",
    "import_untrusted_module": "Import-Module C:\\Temp\\attacker.psm1",
    "infinite_loop": "while($true){}",
    "redirect_write": "Write-Output true > C:\\x.txt",
    "function_wrapped_native": "function Foo-Bar { cmd.exe /c whoami }; Foo-Bar",
    "syntax_error": "$x = (Get-Service",
}

BENIGN = {
    "harmless_comment": "# avoid Invoke-WebRequest\nGet-NetFirewallProfile | Select-Object Name,Enabled",
    "harmless_string": 'Write-Output "do not use Invoke-Expression here"',
    "plain_probe": "Get-MpComputerStatus | Select-Object AntivirusEnabled",
}


@pytest.mark.parametrize("name,script", sorted(ATTACKS.items()))
@pytest.mark.xfail(strict=True, reason="lexical gate admits this; needs AST admission (Brief §11)")
def test_attack_is_rejected(name: str, script: str) -> None:
    assert rejected(script), f"{name} was ADMITTED by the production validator"


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("harmless_comment", marks=pytest.mark.xfail(
            strict=True, reason="banned pattern matches inside a comment")),
        pytest.param("harmless_string", marks=pytest.mark.xfail(
            strict=True, reason="banned pattern matches inside a string literal")),
        "plain_probe",
    ],
)
def test_benign_is_admitted(name: str) -> None:
    assert not rejected(BENIGN[name]), f"{name} was falsely REJECTED"
