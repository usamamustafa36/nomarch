"""Multi-provider LLM support: factory selection, header parsing, Grok client."""

from __future__ import annotations

import json

import pytest

from gateway.api import _llm_from_headers
from gateway.gemini_client import GeminiClient
from gateway.grok_client import GrokClient
from gateway.llm_provider import make_client, resolve_provider


# --- header resolution -------------------------------------------------------


def test_generic_llm_headers_win():
    assert _llm_from_headers("grok", "K", "grok-4", "", "") == ("grok", "K", "grok-4")


def test_legacy_gemini_headers_still_work():
    assert _llm_from_headers("", "", "", "GK", "gemini-2.0-flash") == (
        "gemini", "GK", "gemini-2.0-flash",
    )


def test_no_headers_falls_back_to_env():
    assert _llm_from_headers("", "", "", "", "") == (None, None, None)


# --- factory selection -------------------------------------------------------


def test_explicit_provider_selection():
    assert isinstance(make_client(provider="grok", api_key="k"), GrokClient)
    assert isinstance(make_client(provider="gemini", api_key="k"), GeminiClient)
    # aliases
    assert isinstance(make_client(provider="xai", api_key="k"), GrokClient)


def test_auto_prefers_configured_grok(monkeypatch):
    from gateway import config
    monkeypatch.setattr(config.settings, "xai_api_key", "xk")
    monkeypatch.setattr(config.settings, "gemini_api_key", "gk")
    assert resolve_provider(None, None) == "grok"


def test_auto_uses_gemini_when_only_gemini(monkeypatch):
    from gateway import config
    monkeypatch.setattr(config.settings, "xai_api_key", "")
    monkeypatch.setattr(config.settings, "gemini_api_key", "gk")
    assert resolve_provider("auto", None) == "gemini"


def test_provider_name_attributes():
    assert make_client(provider="grok", api_key="k").provider_name == "grok"
    assert make_client(provider="gemini", api_key="k").provider_name == "gemini"


# --- Grok client request shape (mocked HTTP) ---------------------------------


class _FakeResp:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


class _FakeAsyncClient:
    """Captures the outgoing request and returns a canned OpenAI-style body."""
    captured: dict = {}

    def __init__(self, *a, **k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, headers=None, json=None):
        _FakeAsyncClient.captured = {"url": url, "headers": headers, "json": json}
        return _FakeResp(
            {"choices": [{"message": {"content": json_dumps({"status": "compliant"})}}]}
        )


def json_dumps(d):  # tiny helper so the fake body is a JSON *string*
    return json.dumps(d)


@pytest.mark.asyncio
async def test_grok_client_builds_openai_request(monkeypatch):
    import gateway.grok_client as gc
    monkeypatch.setattr(gc.httpx, "AsyncClient", _FakeAsyncClient)

    client = GrokClient(api_key="secret", model="grok-4", base_url="https://api.x.ai/v1")
    out = await client.generate_json("check the firewall", system="JSON only")

    cap = _FakeAsyncClient.captured
    assert cap["url"] == "https://api.x.ai/v1/chat/completions"
    assert cap["headers"]["Authorization"] == "Bearer secret"
    assert cap["json"]["model"] == "grok-4"
    assert cap["json"]["response_format"] == {"type": "json_object"}
    assert cap["json"]["messages"][0]["role"] == "system"
    assert out == {"status": "compliant"}


def test_grok_unconfigured_returns_not_configured():
    assert GrokClient(api_key="").is_configured() is False
