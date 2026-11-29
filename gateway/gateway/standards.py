"""Registry of compliance standards the generator can target.

Single source of truth: the gateway serves this to the frontend via
GET /v1/standards, the generator uses it for prompts/rebranding, and the
catalog derives per-standard policy directories from it.
"""

from __future__ import annotations

import re

# key → dir (folder under policies/), label (display), yaml_value (policy YAML `standard:` field)
STANDARDS: dict[str, dict[str, str]] = {
    "ISO27001": {"dir": "iso27001", "label": "ISO/IEC 27001", "yaml_value": "ISO27001"},
    "ISO27002": {"dir": "iso27002", "label": "ISO/IEC 27002", "yaml_value": "ISO27002"},
    "ISO27005": {"dir": "iso27005", "label": "ISO/IEC 27005", "yaml_value": "ISO27005"},
    "ISO27017": {"dir": "iso27017", "label": "ISO/IEC 27017", "yaml_value": "ISO27017"},
    "ISO27018": {"dir": "iso27018", "label": "ISO/IEC 27018", "yaml_value": "ISO27018"},
    "ISO27035": {"dir": "iso27035", "label": "ISO/IEC 27035", "yaml_value": "ISO27035"},
    "ISO27701": {"dir": "iso27701", "label": "ISO/IEC 27701", "yaml_value": "ISO27701"},
    "ISO22301": {"dir": "iso22301", "label": "ISO 22301", "yaml_value": "ISO22301"},
    "ISO20000": {"dir": "iso20000", "label": "ISO/IEC 20000-1", "yaml_value": "ISO20000-1"},
    "NIST": {"dir": "nist", "label": "NIST SP 800-53", "yaml_value": "NIST-800-53"},
}

# Control ids used when rebranding the built-in fallback templates (which are
# authored against ISO 27001 Annex A) to another standard. ISO 27017/27018
# extend ISO/IEC 27002:2013 numbering; ISO 27701 maps 27002:2013 clause N to
# its own clause 6.(N-3).
_TOPIC_CONTROLS: dict[str, dict[str, list[str]]] = {
    "NIST": {
        "defender": ["SI-3"],
        "firewall": ["SC-7"],
        "ad_password": ["IA-5"],
        "local_password": ["IA-5"],
        "guest": ["AC-2"],
        "event_logging": ["AU-12", "AU-2"],
        "local_admins": ["AC-6", "AC-2"],
    },
    "ISO27002": {
        "defender": ["8.7"],
        "firewall": ["8.20"],
        "ad_password": ["5.17"],
        "local_password": ["5.17"],
        "guest": ["5.18", "8.2"],
        "event_logging": ["8.15"],
        "local_admins": ["8.2", "5.18"],
    },
    "ISO27017": {
        "defender": ["12.2.1"],
        "firewall": ["13.1.1"],
        "ad_password": ["9.4.3"],
        "local_password": ["9.4.3"],
        "guest": ["9.2.1"],
        "event_logging": ["12.4.1"],
        "local_admins": ["9.2.3"],
    },
    "ISO27701": {
        "defender": ["6.9.2.1"],
        "firewall": ["6.10.1.1"],
        "ad_password": ["6.6.4.3"],
        "local_password": ["6.6.4.3"],
        "guest": ["6.6.2.1"],
        "event_logging": ["6.9.4.1"],
        "local_admins": ["6.6.2.3"],
    },
}
_TOPIC_CONTROLS["ISO27018"] = _TOPIC_CONTROLS["ISO27017"]

# Management-system standards without a Windows-shaped control catalog: point
# fallback templates at the operational clause of the standard.
_CLAUSE_FALLBACK: dict[str, list[str]] = {
    "ISO27005": ["8"],
    "ISO27035": ["6"],
    "ISO22301": ["8"],
    "ISO20000": ["8"],
}


def normalize_standard(value: str | None) -> str:
    """Map a user/API-supplied standard string to a STANDARDS key."""
    v = re.sub(r"[^A-Z0-9]", "", (value or "").upper()).replace("ISOIEC", "ISO")
    if not v:
        return "ISO27001"
    if v.startswith("NIST"):
        return "NIST"
    if v[0].isdigit():  # bare number like "27017"
        v = "ISO" + v
    for key in STANDARDS:
        if v == key:
            return key
    for key in STANDARDS:
        if v.startswith(key):
            return key
    return "ISO27001"


def rebrand_controls(standard: str, topic: str) -> list[str] | None:
    """Control ids for a fallback-template topic under a non-ISO27001 standard."""
    controls = _TOPIC_CONTROLS.get(standard, {}).get(topic)
    if controls:
        return list(controls)
    clause = _CLAUSE_FALLBACK.get(standard)
    return list(clause) if clause else None


def standard_dirs() -> list[str]:
    return [std["dir"] for std in STANDARDS.values()]


def list_standards() -> list[dict[str, str]]:
    return [
        {"key": key, "label": std["label"], "yaml_value": std["yaml_value"]}
        for key, std in STANDARDS.items()
    ]
