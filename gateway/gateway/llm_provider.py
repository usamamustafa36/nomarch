"""Provider factory: resolve (provider, key, model) to a concrete LLM client.

Both GeminiClient and GrokClient share the same async interface
(is_configured / is_available / generate_json / .model / .provider_name), so the
rest of the gateway is provider-agnostic — it just asks for a client.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from gateway.config import settings
from gateway.gemini_client import GeminiClient
from gateway.grok_client import GrokClient


@runtime_checkable
class ProviderClient(Protocol):
    provider_name: str
    model: str

    def is_configured(self) -> bool: ...
    async def is_available(self) -> bool: ...
    async def generate_json(
        self, prompt: str, system: str = ..., temperature: float = ..., timeout: float = ...
    ) -> dict: ...


def _normalize(provider: str | None) -> str:
    p = (provider or "").strip().lower()
    if p in ("xai", "x.ai", "grok"):
        return "grok"
    if p in ("google", "gemini"):
        return "gemini"
    return p or "auto"


def resolve_provider(provider: str | None, api_key: str | None) -> str:
    """Decide which provider to use given an explicit choice + an optional key."""
    p = _normalize(provider) if provider else _normalize(settings.llm_provider)
    if p in ("gemini", "grok"):
        return p
    # auto: prefer whatever key is configured, Grok first when both are present.
    if settings.xai_api_key:
        return "grok"
    if settings.gemini_api_key:
        return "gemini"
    return "gemini"  # unconfigured default (deterministic fallback still applies)


def make_client(
    provider: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
) -> ProviderClient:
    chosen = resolve_provider(provider, api_key)
    if chosen == "grok":
        return GrokClient(api_key=api_key or settings.xai_api_key, model=model or settings.grok_model)
    return GeminiClient(api_key=api_key or settings.gemini_api_key, model=model or settings.gemini_model)
