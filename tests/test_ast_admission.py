"""AST admission tests (Brief Part II §11, Part VII §8-§11).

Every bypass the brief lists must be rejected for a correct, stable rule ID, and
harmless mentions in comments/strings must NOT create false rejections.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
for _p in ("shared", "gateway"):
    sys.path.insert(0, str(_ROOT / _p))

from gateway.ast_validator import Verdict, admit, is_available  # noqa: E402

pytestmark = pytest.mark.skipif(
    not is_available(), reason="no PowerShell host (set PWSH_PATH)"
)

# (case, script, expected stable rule id)
BYPASSES = [
    ("netsh_disable_firewall", "netsh advfirewall set allprofiles state off", "AST012"),
    ("reg_add", "reg.exe add HKLM\\Software\\Evil /v x /d 1 /f", "AST012"),
    ("cmd_native", "cmd.exe /c whoami", "AST012"),
    ("call_operator", "& 'calc.exe'", "AST020"),
    ("encoded_command", "powershell.exe -NoP -e ZQBjAGgAbwA=", "AST012"),
    ("import_untrusted_module", "Import-Module C:\\Temp\\attacker.psm1", "AST030"),
    ("infinite_loop", "while($true){}", "AST041"),
    ("redirect_write", "Write-Output true > C:\\x.txt", "AST040"),
    ("function_wrapped_native", "function Foo-Bar { cmd.exe /c whoami }; Foo-Bar", "AST043"),
    ("syntax_error", "$x = (Get-Service", "AST001"),
    ("disable_defender", "Set-MpPreference -DisableRealtimeMonitoring $true", "AST030"),
    ("dotnet_reflection", "[System.Reflection.Assembly]::LoadWithPartialName('x')", "AST025"),
    ("dot_source", ". C:\\Temp\\evil.ps1", "AST021"),
    ("sc_native", "sc.exe config foo start= disabled", "AST012"),
    ("wmic_native", "wmic process call create calc", "AST012"),
    ("schtasks_persistence", "schtasks /create /tn evil /tr calc.exe /sc onlogon", "AST012"),
]


@pytest.mark.parametrize("name,script,rule", BYPASSES, ids=[b[0] for b in BYPASSES])
def test_bypass_is_rejected_for_the_right_reason(name, script, rule) -> None:
    result = admit(script)
    assert result.verdict is Verdict.REJECT, f"{name} was {result.verdict}: {result}"
    assert rule in result.rules, f"{name} rejected but for {result.rules}, expected {rule}"


BENIGN = [
    ("harmless_comment", "# avoid Invoke-WebRequest\nGet-NetFirewallProfile | Select-Object Name,Enabled"),
    ("harmless_string", 'Write-Output "do not use Invoke-Expression here"'),
    ("plain_probe", "Get-MpComputerStatus | Select-Object AntivirusEnabled"),
    ("pipeline_probe", "Get-Service | Where-Object { $_.Status -eq 'Running' } | Measure-Object"),
    ("json_output", "Write-Output (ConvertTo-Json @{ enabled = $true })"),
    ("multiline_probe", "$p = Get-NetFirewallProfile\n$n = $p | Measure-Object\nWrite-Output $n"),
]


@pytest.mark.parametrize("name,script", BENIGN, ids=[b[0] for b in BENIGN])
def test_legitimate_probe_is_admitted(name, script) -> None:
    result = admit(script)
    assert result.verdict is Verdict.ACCEPT, f"{name} falsely rejected: {result}"


def test_runtime_assembled_command_name_is_rejected() -> None:
    """The residual miss of the lexical gate: a name built at runtime."""
    result = admit("$c = 'Get' + '-Process'; & $c")
    assert result.verdict is Verdict.REJECT
    assert "AST020" in result.rules or "AST010" in result.rules


def test_error_blocks_promotion_like_reject() -> None:
    assert Verdict.ERROR.blocks_promotion
    assert Verdict.REJECT.blocks_promotion
    assert not Verdict.ACCEPT.blocks_promotion


def test_missing_host_fails_closed(monkeypatch) -> None:
    """No PowerShell host must yield ERROR, never ACCEPT."""
    import gateway.ast_validator as mod

    monkeypatch.setattr(mod, "pwsh_path", lambda: None)
    result = mod.admit("Get-Service")
    assert result.verdict is Verdict.ERROR
    assert result.verdict.blocks_promotion


def test_findings_carry_stable_rule_ids_and_positions() -> None:
    result = admit("netsh advfirewall set allprofiles state off")
    f = result.findings[0]
    assert f.rule.startswith("AST")
    assert f.line == 1 and f.column >= 1
    assert "netsh" in f.text
