"""Server-address parsing and first-run config persistence tests."""

from __future__ import annotations

import pytest

from agent import config as agent_config
from agent.core.setup_dialog import parse_server_address


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("192.168.0.43:8000", "http://192.168.0.43:8000"),
        ("192.168.0.43", "http://192.168.0.43:8000"),
        ("http://192.168.0.43:8000", "http://192.168.0.43:8000"),
        ("https://vps.example.com:9443", "https://vps.example.com:9443"),
        ("vps.example.com", "http://vps.example.com:8000"),
        ("  10.0.0.5:8000  ", "http://10.0.0.5:8000"),
    ],
)
def test_parse_server_address_valid(raw, expected):
    assert parse_server_address(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", "   ", "ftp://host:8000", "192.168.0.43:8000/some/path", "http://"],
)
def test_parse_server_address_rejected(raw):
    with pytest.raises(ValueError):
        parse_server_address(raw)


def test_config_not_configured_when_no_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert agent_config.is_configured() is False


def test_save_and_reload_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = agent_config.save_config_file({"api_url": "http://10.0.0.9:8000"})
    assert path.exists()
    assert agent_config.is_configured() is True
    assert agent_config.load_config_file()["api_url"] == "http://10.0.0.9:8000"


def test_save_config_merges_existing_keys(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    agent_config.save_config_file({"enrollment_token": "site-42-token"})
    agent_config.save_config_file({"api_url": "http://10.0.0.9:8000"})
    data = agent_config.load_config_file()
    assert data["enrollment_token"] == "site-42-token"
    assert data["api_url"] == "http://10.0.0.9:8000"
