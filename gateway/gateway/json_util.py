"""Shared JSON parsing helpers for LLM responses."""

from __future__ import annotations

import json
import re
from typing import Any


def extract_json_from_text(text: str) -> dict[str, Any]:
    """Parse JSON from LLM output that may include markdown fences or arrays."""
    cleaned = text.strip()
    if not cleaned:
        return {}

    fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned, re.IGNORECASE)
    if fence:
        cleaned = fence.group(1).strip()

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(cleaned[start : end + 1])
            except json.JSONDecodeError:
                return {}
        else:
            return {}

    if isinstance(parsed, list):
        return parsed[0] if parsed and isinstance(parsed[0], dict) else {}
    return parsed if isinstance(parsed, dict) else {}
