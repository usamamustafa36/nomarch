"""Google Gemini API client for JSON generation."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from gateway.config import settings
from gateway.json_util import extract_json_from_text

logger = logging.getLogger(__name__)

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"


class GeminiClient:
    provider_name = "gemini"

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
    ) -> None:
        self.api_key = api_key or settings.gemini_api_key
        self.model = model or settings.gemini_model

    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key.strip())

    async def is_available(self) -> bool:
        if not self.is_configured():
            return False
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                url = f"{GEMINI_API_BASE}/models/{self.model}"
                resp = await client.get(url, params={"key": self.api_key})
                return resp.status_code == 200
        except Exception:
            return False

    async def generate_json(
        self,
        prompt: str,
        system: str = "Respond with valid JSON only.",
        temperature: float = 0.2,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        if not self.is_configured():
            return {}

        full_prompt = f"{system}\n\n{prompt}" if system else prompt
        payload: dict[str, Any] = {
            "contents": [{"parts": [{"text": full_prompt}]}],
            "generationConfig": {
                "temperature": temperature,
                "responseMimeType": "application/json",
            },
        }

        url = f"{GEMINI_API_BASE}/models/{self.model}:generateContent"
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.post(
                    url,
                    params={"key": self.api_key},
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
                candidates = data.get("candidates") or []
                if not candidates:
                    return {}
                parts = candidates[0].get("content", {}).get("parts") or []
                text = parts[0].get("text", "{}") if parts else "{}"
                return extract_json_from_text(text)
        except Exception as exc:
            logger.warning("Gemini request failed: %s", exc)
            return {}
