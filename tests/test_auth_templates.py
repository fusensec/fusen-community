"""Shipped auth config templates must load with their env vars set."""
from __future__ import annotations

from pathlib import Path

import pytest

from core.exceptions import ConfigError
from dast.auth import load_auth_config

AUTH_DIR = Path(__file__).resolve().parents[1] / "config" / "auth"

ENV = {
    "APP_USERNAME": "user@example.com",
    "APP_PASSWORD": "secret",
    "CRAPI_EMAIL": "crapi@example.com",
    "CRAPI_PASSWORD": "secret",
    "SESSION_COOKIE": "abc123",
    "API_TOKEN": "tok123",
    "BASIC_USER": "user",
    "BASIC_PASSWORD": "secret",
    "API_KEY": "key123",
}


@pytest.mark.parametrize("filename,expected_type", [
    ("form.yaml", "form"),
    ("crapi.yaml", "form"),
    ("cookie.yaml", "cookie"),
    ("bearer.yaml", "bearer"),
    ("basic.yaml", "basic"),
    ("header.yaml", "header"),
])
def test_template_loads(filename, expected_type, monkeypatch):
    for name, value in ENV.items():
        monkeypatch.setenv(name, value)
    cfg = load_auth_config(AUTH_DIR / filename)
    assert cfg.type == expected_type
    assert cfg.is_configured()
    assert cfg.source_path


def test_missing_env_var_fails_loudly(monkeypatch):
    monkeypatch.delenv("APP_PASSWORD", raising=False)
    monkeypatch.setenv("APP_USERNAME", "user@example.com")
    with pytest.raises(ConfigError, match="APP_PASSWORD"):
        load_auth_config(AUTH_DIR / "form.yaml")
