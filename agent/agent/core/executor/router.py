"""PowerShell and CMD execution with safety bounds."""

from __future__ import annotations

import os
import platform
import subprocess
import time
from dataclasses import dataclass

from compliance_shared.models import CommandSpec, ExecutionResult, ShellType

from agent.config import settings


@dataclass
class ShellRouter:
    """Decide PowerShell vs CMD based on policy metadata and template ID."""

    @staticmethod
    def resolve(spec: CommandSpec) -> ShellType:
        if spec.shell != ShellType.AUTO:
            return spec.shell
        if spec.template_id.startswith("cmd_"):
            return ShellType.CMD
        registry_keywords = ("registry", "gpo", "wmi", "audit", "defender", "bitlocker")
        combined = f"{spec.template_id} {spec.description}".lower()
        if any(k in combined for k in registry_keywords):
            return ShellType.POWERSHELL
        return ShellType.POWERSHELL


class CommandExecutor:
    def __init__(self, timeout: int | None = None) -> None:
        self.timeout = timeout or settings.command_timeout_seconds
        self.max_output = settings.max_output_bytes

    def execute(self, spec: CommandSpec) -> ExecutionResult:
        shell = ShellRouter.resolve(spec)
        start = time.time()

        if shell == ShellType.POWERSHELL:
            result = self._run_powershell(spec)
        else:
            result = self._run_cmd(spec)

        duration_ms = int((time.time() - start) * 1000)
        return ExecutionResult(
            command_id=spec.id,
            exit_code=result.returncode,
            stdout=self._truncate(result.stdout),
            stderr=self._truncate(result.stderr),
            duration_ms=duration_ms,
            elevated=spec.requires_elevation,
        )

    def _run_powershell(self, spec: CommandSpec) -> subprocess.CompletedProcess:
        exe = self._find_powershell()
        script = self._extract_powershell_script(spec.command)
        args = [
            exe,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ]
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=self.timeout,
            shell=False,
        )

    def _extract_powershell_script(self, command: str) -> str:
        """Return raw script body; strip legacy flag prefixes if present."""
        cmd = command.strip()
        marker = "-Command"
        if marker.lower() in cmd.lower():
            idx = cmd.lower().index(marker.lower())
            script = cmd[idx + len(marker):].strip()
            if (script.startswith("'") and script.endswith("'")) or (
                script.startswith('"') and script.endswith('"')
            ):
                script = script[1:-1]
            return script.replace("''", "'")
        return cmd

    def _run_cmd(self, spec: CommandSpec) -> subprocess.CompletedProcess:
        cmd_exe = self._find_cmd()
        return subprocess.run(
            [cmd_exe, "/c", spec.command],
            capture_output=True,
            text=True,
            timeout=self.timeout,
            shell=False,
        )

    def _find_powershell(self) -> str:
        if platform.system() != "Windows":
            return "pwsh"

        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        candidates = [
            os.path.join(system_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            r"C:\Program Files (x86)\PowerShell\7\pwsh.exe",
        ]
        for path in candidates:
            if os.path.isfile(path):
                return path

        raise FileNotFoundError(
            "PowerShell not found. Install Windows PowerShell or PowerShell 7."
        )

    def _find_cmd(self) -> str:
        if platform.system() == "Windows":
            system_root = os.environ.get("SystemRoot", r"C:\Windows")
            path = os.path.join(system_root, "System32", "cmd.exe")
            if os.path.isfile(path):
                return path
        return "cmd.exe"

    def _truncate(self, text: str | None) -> str:
        if not text:
            return ""
        encoded = text.encode("utf-8", errors="replace")
        if len(encoded) > self.max_output:
            return encoded[: self.max_output].decode("utf-8", errors="replace") + "\n...[truncated]"
        return text
