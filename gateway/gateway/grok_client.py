"""xAI Grok API client (OpenAI-compatible) for JSON generation.

Mirrors GeminiClient's interface so the two are interchangeable behind the
provider factory. x.ai exposes an OpenAI-style /chat/completions endpoint.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from gateway.config import settings
from gateway.json_util import extract_json_from_text

logger = logging.getLogger(__name__)

provider_name = "grok"


class GrokClient:
    provider_name = "grok"

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
    ) -> None:
        self.api_key = api_key or settings.xai_api_key
        self.model = model or settings.grok_model
        self.base_url = (base_url or settings.xai_base_url).rstrip("/")

    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key.strip())

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}

    async def is_available(self) -> bool:
        if not self.is_configured():
            return False
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(f"{self.base_url}/models", headers=self._headers())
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

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "temperature": temperature,
            "response_format": {"type": "json_object"},
        }
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.post(
                    f"{self.base_url}/chat/completions",
                    headers=self._headers(),
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
                choices = data.get("choices") or []
                if not choices:
                    return {}
                text = choices[0].get("message", {}).get("content", "{}") or "{}"
                return extract_json_from_text(text)
        except Exception as exc:
            logger.warning("Grok request failed: %s", exc)
            return {}
