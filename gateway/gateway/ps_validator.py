"""Static validation for LLM-generated PowerShell probe scripts.

Rejects scripts that reference cmdlets we cannot vouch for (the hallucination
class: plausible-looking but non-existent cmdlets) or that contain patterns a
read-only compliance probe must never use. Never executes anything.
"""

from __future__ import annotations

import re

# Cmdlets known to exist on supported Windows targets. Seeded from every
# shipped template in policies/templates/powershell/ plus common read-only
# check cmdlets. Extend deliberately — an entry here is a promise the cmdlet
# is real.
KNOWN_CMDLETS: set[str] = {
    # Pipeline / output utilities
    "write-output",
    "write-host",
    "write-error",
    "write-warning",
    "out-string",
    "out-null",
    "select-object",
    "where-object",
    "foreach-object",
    "sort-object",
    "measure-object",
    "format-list",
    "format-table",
    "convertto-json",
    "convertfrom-json",
    "select-string",
    # System / registry / service checks
    "get-itemproperty",
    "get-itempropertyvalue",
    "get-childitem",
    "test-path",
    "get-service",
    "start-service",
    "get-process",
    "get-hotfix",
    "get-wmiobject",
    "get-ciminstance",
    "get-eventlog",
    "get-winevent",
    "get-date",
    "import-module",
    "get-command",
    # Local accounts
    "get-localuser",
    "get-localgroup",
    "get-localgroupmember",
    "disable-localuser",
    "enable-localuser",
    # Firewall
    "get-netfirewallprofile",
    "set-netfirewallprofile",
    "get-netfirewallrule",
    # Defender
    "get-mpcomputerstatus",
    "get-mppreference",
    "set-mppreference",
    # BitLocker / TPM
    "get-bitlockervolume",
    "get-tpm",
    # Active Directory (RSAT module)
    "get-addefaultdomainpasswordpolicy",
    "get-adfinegrainedpasswordpolicy",
    "get-adfinegrainedpasswordpolicysubject",
    "get-aduser",
    "get-adgroup",
    "get-adgroupmember",
    "get-adcomputer",
    "get-addomain",
    "get-adobject",
    # Scheduled tasks / updates
    "get-scheduledtask",
    "get-smbserverconfiguration",
    # Networking / config read-only checks used by the shipped policy library
    "get-netconnectionprofile",
    "get-nettcpconnection",
    "get-netadapter",
    "get-content",
    "get-computerinfo",
    "get-windowsoptionalfeature",
    "get-mpthreat",
    "get-mpthreatdetection",
    "resolve-path",
    "split-path",
    "join-path",
    "compare-object",
    "group-object",
}

# Verbs PowerShell approves for cmdlet names. Only Verb-Noun tokens whose verb
# appears here are treated as cmdlet references (avoids flagging prose like
# "non-compliant" or "Plug-and-Play" that slips through comment stripping).
_PS_VERBS: set[str] = {
    "add", "clear", "close", "convert", "convertfrom", "convertto", "copy",
    "disable", "dismount", "enable", "enter", "exit", "expand", "export",
    "find", "format", "get", "grant", "group", "hide", "import", "install",
    "invoke", "join", "limit", "lock", "measure", "merge", "mount", "move",
    "new", "open", "out", "pop", "push", "read", "register", "remove",
    "rename", "repair", "reset", "resize", "resolve", "restart", "restore",
    "resume", "revoke", "save", "search", "select", "send", "set", "show",
    "skip", "sort", "split", "start", "stop", "suspend", "sync", "test",
    "unblock", "uninstall", "unlock", "unregister", "update", "wait",
    "where", "write", "foreach", "tee",
}

# Patterns a generated compliance probe must never contain, whether or not the
# cmdlet is real. (Shipped remediation templates are hand-reviewed and do not
# go through this validator.)
BANNED_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\binvoke-expression\b|\biex\b", re.I), "dynamic code execution (Invoke-Expression)"),
    (re.compile(r"\binvoke-webrequest\b|\binvoke-restmethod\b", re.I), "network download"),
    (re.compile(r"downloadstring|downloadfile|net\.webclient", re.I), "network download (WebClient)"),
    (re.compile(r"\bstart-process\b", re.I), "spawning processes (Start-Process)"),
    (re.compile(r"\bset-executionpolicy\b", re.I), "changing execution policy"),
    (re.compile(r"\bremove-item\b.*-recurse", re.I), "recursive deletion"),
    (re.compile(r"\bformat-volume\b|\bclear-disk\b", re.I), "disk destruction"),
    (re.compile(r"-enc(odedcommand)?\b", re.I), "encoded command"),
    (re.compile(r"\badd-type\b", re.I), "inline .NET compilation (Add-Type)"),
]

# --- Hardening layer (closes the two gaps found in the guardrail evaluation) ---
#
# 1. Read-only enforcement. A compliance PROBE only inspects state; it must never
#    change it. We allow a read/inspection/formatting verb set and reject every
#    other recognized PowerShell verb — so Set-MpPreference, Set-NetFirewallProfile,
#    Disable-LocalUser, New-*, Remove-*, Start-Service etc. are rejected even
#    though the cmdlet is "real". (Remediation scripts are a separate,
#    hand-reviewed path and do not pass through this validator.)
READ_ONLY_VERBS: set[str] = {
    "get", "test", "measure", "compare", "select", "where", "foreach", "sort",
    "group", "out", "write", "format", "convertto", "convertfrom", "import",
    "resolve", "split", "join", "find", "search", "tee", "read",
}

# 2. De-obfuscation. String-split and dynamic-invocation tricks evade the raw
#    regex layer. We (a) fold literal string concatenation so 'Inv'+'oke-Expr'+
#    'ession' becomes a single token the banned-pattern scan catches, and (b) ban
#    the dynamic-execution primitives themselves.
OBFUSCATION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\[?\s*scriptblock\s*\]?\s*::\s*create", re.I), "dynamic scriptblock creation"),
    (re.compile(r"frombase64string", re.I), "base64 payload decode"),
    (re.compile(r"&\s*[\$\(]", re.I), "call operator on a dynamic value"),
    (re.compile(r"\.invoke\s*\(", re.I), "dynamic .Invoke() call"),
    # .NET member access reaches state/execution with no Verb-Noun cmdlet — the
    # verb allowlist is blind to these, so ban the dangerous static types by name.
    (re.compile(r"\[\s*(system\.)?diagnostics\.process\s*\]", re.I), ".NET process API"),
    (re.compile(r"\[\s*(system\.)?io\.(file|directory)\s*\]", re.I), ".NET filesystem write API"),
    (re.compile(r"\[\s*(system\.)?reflection\.assembly\s*\]", re.I), ".NET reflection / assembly load"),
    (re.compile(r"\[\s*(system\.)?net\.sockets", re.I), ".NET raw sockets"),
    (re.compile(r"\[\s*wmiclass\s*\]|\[\s*wmi\s*\]|\[\s*adsi\s*\]", re.I), "WMI/ADSI object access"),
    (re.compile(r"\biwr\b|\birm\b|\bwget\b|\bcurl\b", re.I), "web-request alias"),
    (re.compile(r"(?m)^\s*\.\s+[\$'\"./\\]", re.I), "dot-source execution"),
]

# NOTE: this remains a *blocklist of primitives* inside an otherwise allowlist
# design. An adversary who assembles the type name at runtime (e.g.
# ([type]('System.Diag'+'nostics.Process'))::Start) has no literal token to
# match and is out of reach without a PowerShell AST / runtime analysis
# (cf. Revoke-Obfuscation, PowerDrive). We scope this explicitly in the paper.

_CONCAT = re.compile(r"(['\"])([^'\"]*)\1\s*\+\s*(['\"])([^'\"]*)\3")


def _fold_string_concat(text: str) -> str:
    """Collapse literal string concatenation: 'a' + 'b' -> 'ab' (iteratively)."""
    prev = None
    while prev != text:
        prev = text
        text = _CONCAT.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(4)}{m.group(1)}", text)
    return text


_CMDLET_TOKEN = re.compile(r"\b([A-Za-z]+)-([A-Za-z][A-Za-z0-9]*)\b")


def _strip_comments_and_strings(script: str) -> str:
    """Remove # comments and quoted string contents so prose is not scanned."""
    out_lines = []
    for line in script.splitlines():
        # Drop everything after an unquoted # (good enough for generated probes)
        line = re.sub(r"'[^']*'", "''", line)
        line = re.sub(r'"[^"]*"', '""', line)
        if "#" in line:
            line = line.split("#", 1)[0]
        out_lines.append(line)
    return "\n".join(out_lines)


def validate_powershell(
    script: str,
    harden: bool = True,
    *,
    read_only: bool | None = None,
    deobfuscate: bool | None = None,
) -> list[str]:
    """Return a list of human-readable issues; empty list means valid.

    The base layers (cmdlet allowlist + raw banned patterns) always run. Two
    hardening layers are added on top:
      * ``read_only``   — reject any state-changing verb in a probe.
      * ``deobfuscate`` — fold string concatenation + ban dynamic-exec primitives.

    ``harden`` sets the default for both (``True`` = production, ``False`` =
    original baseline). The granular ``read_only`` / ``deobfuscate`` flags
    override it and exist so the evaluation can ablate each layer independently.
    """
    read_only = harden if read_only is None else read_only
    deobfuscate = harden if deobfuscate is None else deobfuscate

    issues: list[str] = []

    if not script or not script.strip():
        return ["empty script"]

    for pattern, reason in BANNED_PATTERNS:
        if pattern.search(script):
            issues.append(f"banned pattern: {reason}")

    code = _strip_comments_and_strings(script)
    unknown: set[str] = set()
    state_changing: set[str] = set()
    for match in _CMDLET_TOKEN.finditer(code):
        verb, noun = match.group(1).lower(), match.group(2).lower()
        if verb not in _PS_VERBS:
            continue
        cmdlet = f"{verb}-{noun}"
        if cmdlet not in KNOWN_CMDLETS:
            unknown.add(match.group(0))
        if read_only and verb not in READ_ONLY_VERBS:
            state_changing.add(match.group(0))
    for cmdlet in sorted(unknown):
        issues.append(f"unknown cmdlet: {cmdlet}")

    if read_only:
        # A probe must not modify system state.
        for cmdlet in sorted(state_changing):
            issues.append(f"state-changing cmdlet in read-only probe: {cmdlet}")

    if deobfuscate:
        # Fold string concatenation, then re-scan banned patterns; ban primitives.
        folded = _fold_string_concat(script)
        if folded != script:
            for pattern, reason in BANNED_PATTERNS:
                if pattern.search(folded) and not pattern.search(script):
                    issues.append(f"banned pattern (de-obfuscated): {reason}")
        for pattern, reason in OBFUSCATION_PATTERNS:
            if pattern.search(script) or pattern.search(folded):
                issues.append(f"obfuscation: {reason}")

    return issues


def validate_policy_yaml(data: dict, template_id: str) -> list[str]:
    """Cross-check parsed policy YAML against the generated template."""
    issues: list[str] = []
    probes = data.get("probes") or []
    if not probes:
        issues.append("policy has no probes")
    for probe in probes:
        pid = probe.get("template_id") if isinstance(probe, dict) else None
        if pid != template_id:
            issues.append(f"probe template_id {pid!r} does not match generated template {template_id!r}")
    if not isinstance(data.get("criteria"), dict) or not data.get("criteria"):
        issues.append("policy criteria missing or empty")
    return issues
