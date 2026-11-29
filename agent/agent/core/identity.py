"""Stable machine identity for agent registration."""

from __future__ import annotations

import logging
import platform
import uuid
from pathlib import Path

logger = logging.getLogger(__name__)


def get_machine_id(cache_dir: str) -> str:
    """Return a stable per-machine identifier.

    Windows: the cryptography MachineGuid (survives agent reinstalls and
    hostname changes). Linux: /etc/machine-id. Fallback: a uuid persisted in
    the agent cache directory.
    """
    if platform.system() == "Windows":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
            ) as key:
                value, _ = winreg.QueryValueEx(key, "MachineGuid")
                if value:
                    return str(value)
        except OSError:
            logger.debug("MachineGuid unavailable; falling back to cached id")
    else:
        try:
            text = Path("/etc/machine-id").read_text(encoding="utf-8").strip()
            if text:
                return text
        except OSError:
            pass

    id_file = Path(cache_dir) / "machine_id"
    try:
        if id_file.exists():
            cached = id_file.read_text(encoding="utf-8").strip()
            if cached:
                return cached
        id_file.parent.mkdir(parents=True, exist_ok=True)
        generated = str(uuid.uuid4())
        id_file.write_text(generated, encoding="utf-8")
        return generated
    except OSError:
        # Last resort: unstable, but registration still works via hostname match
        return str(uuid.uuid4())
