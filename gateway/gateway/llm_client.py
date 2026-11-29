"""LLM client — Gemini with deterministic rule-based fallback."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from gateway.config import settings
from gateway.llm_provider import make_client

logger = logging.getLogger(__name__)


class LLMClient:
    """Route inference to the configured provider (Gemini or Grok), falling back
    to deterministic rules when no key is set or the call fails."""

    def __init__(
        self,
        provider: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        # Back-compat aliases (older call sites pass gemini_* explicitly).
        gemini_api_key: str | None = None,
        gemini_model: str | None = None,
    ) -> None:
        if gemini_api_key is not None and api_key is None:
            api_key, provider = gemini_api_key, provider or "gemini"
        if gemini_model is not None and model is None:
            model = gemini_model
        self.client = make_client(provider=provider, api_key=api_key, model=model)

    @property
    def active_model_name(self) -> str:
        return self.client.model

    @property
    def provider_name(self) -> str:
        return self.client.provider_name

    async def is_available(self) -> bool:
        if not settings.use_llm:
            return False
        return await self.client.is_available()

    async def generate_json(
        self,
        prompt: str,
        system: str = "You are a Windows compliance expert. Respond with valid JSON only.",
        schema: dict[str, Any] | None = None,
        temperature: float = 0.1,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        if not settings.use_llm:
            return {}
        result = await self.client.generate_json(
            prompt, system=system, temperature=temperature, timeout=timeout
        )
        if not result:
            logger.info("Gemini unavailable or empty response — caller falls back to deterministic analysis")
        return result

    async def analyze_compliance(
        self,
        policy_name: str,
        criteria: dict[str, Any],
        stdout: str,
    ) -> dict[str, Any]:
        prompt = f"""Analyze this Windows compliance check output.

Policy: {policy_name}
Expected criteria: {json.dumps(criteria)}
Command output:
{stdout[:4000]}

Return JSON with keys: status (compliant|non_compliant|partial|error), title, description, expected (string), actual (string), severity (low|medium|high|critical)."""

        if settings.use_llm and await self.is_available():
            result = await self.generate_json(prompt)
            if result and result.get("status"):
                result["analyzed_by"] = "llm"
                result["analysis_model"] = self.active_model_name
                result["analysis_provider"] = self.provider_name
                return result

        fallback = self._deterministic_analyze(policy_name, criteria, stdout)
        fallback["analyzed_by"] = "rules"
        return fallback

    async def enrich_check_plan(
        self,
        policy_name: str,
        policy_description: str,
        os_version: str,
        os_build: str,
        plan_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Use LLM via MCP flow to validate/refine a check plan."""
        prompt = f"""Review this Windows compliance check plan.

Policy: {policy_name}
Description: {policy_description}
OS: {os_version} build {os_build}
Current plan: {json.dumps(plan_data)}

Return JSON with keys: shell_preference (powershell|cmd), notes (string), probes_ok (boolean).
Keep the same probe template_ids; only suggest shell preference and validation notes."""

        if settings.use_llm and await self.is_available():
            result = await self.generate_json(prompt)
            if result:
                if result.get("shell_preference"):
                    plan_data["shell_preference"] = result["shell_preference"]
                if result.get("notes"):
                    plan_data["notes"] = result["notes"]
        return plan_data

    def _deterministic_analyze(
        self, policy_name: str, criteria: dict[str, Any], stdout: str
    ) -> dict[str, Any]:
        lower = stdout.lower()

        if "password" in policy_name.lower() or "min_password_length" in criteria:
            return self._analyze_password_policy(criteria, stdout, lower)
        if "admin" in policy_name.lower():
            return self._analyze_local_admins(criteria, stdout, lower)
        if "event" in policy_name.lower() or "audit" in policy_name.lower():
            return self._analyze_event_logging(criteria, stdout, lower)
        if "firewall" in policy_name.lower():
            return self._analyze_firewall(criteria, stdout, lower)
        if "defender" in policy_name.lower() or "antivirus" in policy_name.lower():
            return self._analyze_defender(criteria, stdout, lower)
        if "guest" in policy_name.lower():
            return self._analyze_guest_account(criteria, stdout, lower)

        return {
            "status": "partial",
            "title": f"Manual review required: {policy_name}",
            "description": "Could not automatically determine compliance status.",
            "expected": str(criteria),
            "actual": stdout[:500],
            "severity": "medium",
        }

    def _analyze_password_policy(
        self, criteria: dict[str, Any], stdout: str, lower: str
    ) -> dict[str, Any]:
        min_required = criteria.get("min_password_length", 14)
        max_age_required = criteria.get("max_password_age_days", 90)
        min_match = re.search(r"minimum password length:\s+(\d+)", lower)
        age_match = re.search(r"maximum password age \(days\):\s+(\d+)", lower)
        complexity_match = re.search(
            r"password complexity requirements:\s+(enabled|disabled)", lower
        )
        issues = []
        actual_parts = []
        if min_match:
            actual_min = int(min_match.group(1))
            actual_parts.append(f"Min length: {actual_min}")
            if actual_min < min_required:
                issues.append(
                    f"Minimum password length is {actual_min}; required {min_required}"
                )
        if age_match:
            actual_age = int(age_match.group(1))
            actual_parts.append(f"Max age: {actual_age} days")
            if actual_age > max_age_required or actual_age == 0:
                issues.append(
                    f"Maximum password age is {actual_age} days; required <= {max_age_required}"
                )
        if complexity_match:
            comp = complexity_match.group(1)
            actual_parts.append(f"Complexity: {comp}")
            if criteria.get("password_complexity") and comp == "disabled":
                issues.append("Password complexity is disabled")
        if issues:
            return {
                "status": "non_compliant",
                "title": "Password policy non-compliant",
                "description": "; ".join(issues),
                "expected": f"Min length {min_required}, max age {max_age_required} days, complexity enabled",
                "actual": "; ".join(actual_parts) or stdout[:300],
                "severity": "high",
            }
        return {
            "status": "compliant",
            "title": "Password policy compliant",
            "description": "Local password policy meets configured requirements.",
            "expected": str(criteria),
            "actual": "; ".join(actual_parts),
            "severity": "low",
        }

    def _analyze_local_admins(
        self, criteria: dict[str, Any], stdout: str, lower: str
    ) -> dict[str, Any]:
        max_admins = criteria.get("max_local_admins", 3)
        lines = [
            l.strip()
            for l in stdout.strip().splitlines()
            if l.strip() and not l.startswith("-")
        ]
        member_lines = [
            l for l in lines if l and not l.startswith("---") and "member" not in l.lower()
        ]
        count_match = re.search(r"(\d+)\s+member", lower)
        count = int(count_match.group(1)) if count_match else len(member_lines)
        if count > max_admins:
            return {
                "status": "non_compliant",
                "title": "Too many local administrators",
                "description": f"Found {count} local admin accounts; maximum allowed is {max_admins}",
                "expected": f"<= {max_admins} local administrators",
                "actual": f"{count} members: {', '.join(member_lines[:5])}",
                "severity": "high",
            }
        return {
            "status": "compliant",
            "title": "Local administrators within limits",
            "description": f"Found {count} local administrator account(s).",
            "expected": f"<= {max_admins} local administrators",
            "actual": f"{count} members",
            "severity": "low",
        }

    def _analyze_firewall(
        self, criteria: dict[str, Any], stdout: str, lower: str
    ) -> dict[str, Any]:
        required = criteria.get("profiles", ["Domain", "Private", "Public"])
        disabled = []
        enabled = []
        for profile in required:
            pattern = rf"profile:\s+{profile.lower()}\s+enabled:\s+(true|false)"
            match = re.search(pattern, lower)
            if match:
                if match.group(1) == "true":
                    enabled.append(profile)
                else:
                    disabled.append(profile)
        if disabled:
            return {
                "status": "non_compliant",
                "title": "Windows Firewall disabled on one or more profiles",
                "description": f"Firewall disabled on: {', '.join(disabled)}",
                "expected": f"Firewall enabled on {', '.join(required)}",
                "actual": f"Enabled: {', '.join(enabled) or 'none'}; Disabled: {', '.join(disabled)}",
                "severity": "high",
            }
        if len(enabled) >= len(required):
            return {
                "status": "compliant",
                "title": "Windows Firewall enabled on all profiles",
                "description": "Domain, Private, and Public firewall profiles are enabled.",
                "expected": f"Firewall enabled on {', '.join(required)}",
                "actual": f"All profiles enabled: {', '.join(enabled)}",
                "severity": "low",
            }
        return {
            "status": "partial",
            "title": "Firewall status incomplete",
            "description": "Could not verify all required firewall profiles.",
            "expected": str(criteria),
            "actual": stdout[:400],
            "severity": "medium",
        }

    def _analyze_defender(
        self, criteria: dict[str, Any], stdout: str, lower: str
    ) -> dict[str, Any]:
        issues = []
        av = re.search(r"antiviruseenabled:\s*(true|false)", lower)
        rtp = re.search(r"realtimerprotectionenabled:\s*(true|false)", lower)
        am = re.search(r"amserviceenabled:\s*(true|false)", lower)
        sig_age = re.search(r"antivirussignatureage:\s*(\d+)", lower)
        max_sig = criteria.get("max_signature_age_days", 7)

        if av and av.group(1) == "false":
            issues.append("Antivirus is disabled")
        if rtp and rtp.group(1) == "false":
            issues.append("Real-time protection is disabled")
        if am and am.group(1) == "false":
            issues.append("Antimalware service is not running")
        if sig_age and int(sig_age.group(1)) > max_sig:
            issues.append(f"Signature age {sig_age.group(1)} days exceeds {max_sig}")

        if issues:
            return {
                "status": "non_compliant",
                "title": "Microsoft Defender not fully enabled",
                "description": "; ".join(issues),
                "expected": "Defender enabled, real-time protection on, signatures current",
                "actual": stdout[:400],
                "severity": "high",
            }
        if av and av.group(1) == "true" and rtp and rtp.group(1) == "true":
            return {
                "status": "compliant",
                "title": "Microsoft Defender active",
                "description": "Defender antivirus and real-time protection are enabled.",
                "expected": str(criteria),
                "actual": stdout[:300],
                "severity": "low",
            }
        return {
            "status": "partial",
            "title": "Defender status unclear",
            "description": "Could not fully parse Defender status output.",
            "expected": str(criteria),
            "actual": stdout[:400],
            "severity": "medium",
        }

    def _analyze_guest_account(
        self, criteria: dict[str, Any], stdout: str, lower: str
    ) -> dict[str, Any]:
        enabled_match = re.search(r"guest account enabled:\s+(true|false)", lower)
        non_compliant_phrase = "enabled (non-compliant)" in lower or "guest account is enabled" in lower

        if enabled_match and enabled_match.group(1) == "true":
            return {
                "status": "non_compliant",
                "title": "Guest account is enabled",
                "description": "The built-in Guest account must be disabled.",
                "expected": "Guest account disabled",
                "actual": "Guest account enabled: True",
                "severity": "high",
            }
        if non_compliant_phrase:
            return {
                "status": "non_compliant",
                "title": "Guest account is enabled",
                "description": "The built-in Guest account must be disabled.",
                "expected": "Guest account disabled",
                "actual": stdout[:300],
                "severity": "high",
            }
        if enabled_match and enabled_match.group(1) == "false":
            return {
                "status": "compliant",
                "title": "Guest account disabled",
                "description": "The built-in Guest account is disabled or absent.",
                "expected": "Guest account disabled",
                "actual": "Guest account enabled: False",
                "severity": "low",
            }
        if "compliant" in lower and "disabled" in lower:
            return {
                "status": "compliant",
                "title": "Guest account disabled",
                "description": "Guest account is disabled or not present.",
                "expected": "Guest account disabled",
                "actual": stdout[:300],
                "severity": "low",
            }
        return {
            "status": "partial",
            "title": "Guest account status unclear",
            "description": "Could not determine Guest account state.",
            "expected": str(criteria),
            "actual": stdout[:400],
            "severity": "medium",
        }

    def _analyze_event_logging(
        self, criteria: dict[str, Any], stdout: str, lower: str
    ) -> dict[str, Any]:
        issues = []
        if criteria.get("audit_logon") and "logon" not in lower:
            issues.append("Logon audit policy not detected")
        if criteria.get("audit_policy_change") and "policy change" not in lower:
            issues.append("Policy change audit not detected")
        if issues:
            return {
                "status": "non_compliant",
                "title": "Event logging incomplete",
                "description": "; ".join(issues),
                "expected": str(criteria),
                "actual": stdout[:400],
                "severity": "medium",
            }
        return {
            "status": "compliant",
            "title": "Event logging configured",
            "description": "Audit policy and security log settings appear configured.",
            "expected": str(criteria),
            "actual": stdout[:400],
            "severity": "low",
        }
