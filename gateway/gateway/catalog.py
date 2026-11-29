"""Load policy packs and command templates from disk."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from compliance_shared.models import ProbeSpec, ShellType


class PolicyCatalog:
    def __init__(self, policies_dir: str | Path) -> None:
        self.policies_dir = Path(policies_dir)
        self._policies: dict[str, dict[str, Any]] = {}
        self._owners: dict[str, str | None] = {}
        self._templates: dict[str, str] = {}
        self.reload()

    def reload(self) -> None:
        self._policies.clear()
        self._owners.clear()
        self._templates.clear()

        # Every subdirectory except templates/ holds policy YAMLs for one standard
        # (iso27001/, iso27017/, nist/, ...). _custom/ nests one level deeper,
        # one subdirectory per org, and those policies are private to that org.
        if self.policies_dir.exists():
            for std_dir in sorted(self.policies_dir.iterdir()):
                if not std_dir.is_dir() or std_dir.name.startswith(".") or std_dir.name == "templates":
                    continue
                paths = (
                    sorted(std_dir.glob("*/*.yaml"))
                    if std_dir.name == "_custom"
                    else sorted(std_dir.glob("*.yaml"))
                )
                for path in paths:
                    with open(path, encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                        if data and "id" in data:
                            self._policies[data["id"]] = data
                            self._owners[data["id"]] = data.get("owner_org_id")

        ps_dir = self.policies_dir / "templates" / "powershell"
        if ps_dir.exists():
            for path in ps_dir.glob("*.ps1"):
                template_id = path.stem
                self._templates[template_id] = path.read_text(encoding="utf-8")

        cmd_dir = self.policies_dir / "templates" / "cmd"
        if cmd_dir.exists():
            for path in cmd_dir.glob("*.cmd"):
                template_id = path.stem
                self._templates[template_id] = path.read_text(encoding="utf-8")

    def owner_of(self, policy_id: str) -> str | None:
        """org_id that privately owns this policy, or None if it's a shared built-in."""
        return self._owners.get(policy_id)

    def _visible_to(self, policy_id: str, org_id: str | None) -> bool:
        """A policy is visible if it's a shared built-in (no owner) or owned by org_id."""
        owner = self._owners.get(policy_id)
        return owner is None or owner == org_id

    def get_policy(self, policy_id: str, org_id: str | None = None) -> dict[str, Any] | None:
        if not self._visible_to(policy_id, org_id):
            return None
        return self._policies.get(policy_id)

    def list_policies(self) -> list[dict[str, Any]]:
        return list(self._policies.values())

    def get_template(self, template_id: str) -> str | None:
        return self._templates.get(template_id)

    def list_template_ids(self) -> list[str]:
        return list(self._templates.keys())

    def build_check_plan(self, policy_id: str, org_id: str | None = None) -> dict[str, Any] | None:
        policy = self.get_policy(policy_id, org_id=org_id)
        if not policy:
            return None

        probes = []
        for probe in policy.get("probes", []):
            probes.append(
                ProbeSpec(
                    id=probe["id"],
                    description=probe.get("description", ""),
                    template_id=probe["template_id"],
                    shell=ShellType(probe.get("shell", "auto")),
                    parameters=probe.get("parameters", {}),
                ).model_dump()
            )

        return {
            "policy_id": policy_id,
            "probes": probes,
            "shell_preference": policy.get("shell_preference", "auto"),
            "evidence_required": list(policy.get("criteria", {}).keys()),
            "expected_criteria": policy.get("criteria", {}),
            "notes": policy.get("description"),
        }
