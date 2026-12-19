"""Per-scan profile/auth settings from the web GUI reach the worker."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from dast.auth import auth_config_from_dict
from cloud.services.scan_config import (
    normalize_scan_config, seal_scan_config, unseal_auth,
)


def test_normalize_drops_unknown_keys_and_bad_profiles():
    cfg = normalize_scan_config({
        "profile": "turbo",
        "enabled_checks": ["sqli", "x" * 100, "api-scan"],
        "auth": {"type": "magic"},
        "evil": "drop",
    })
    assert cfg == {"enabled_checks": ["sqli", "api-scan"]}


def test_seal_hides_plaintext_auth_and_roundtrips(monkeypatch):
    monkeypatch.setattr(
        "cloud.settings.get_settings",
        lambda: SimpleNamespace(secret_key="x" * 40),
    )
    raw = {
        "profile": "normal",
        "enabled_checks": ["sqli"],
        "auth": {"type": "bearer", "bearer_token": "supersecret"},
    }
    stored = seal_scan_config(raw)
    assert "auth" not in stored
    assert "supersecret" not in str(stored)
    assert stored["profile"] == "normal"
    assert unseal_auth(stored) == raw["auth"]


def test_auth_config_from_dict_supports_all_types():
    for auth in (
        {"type": "form", "login": {"url": "https://x/login",
                                    "fields": {"username": "u",
                                               "password": "p"},
                                    "success": {"url_contains": "/home"}}},
        {"type": "recorded", "login": {
            "password": "p",
            "success": {"url_contains": "/home"},
            "steps": [{"type": "navigate", "url": "https://x/login"},
                      {"type": "fill", "selector": "#passw",
                       "value": "${env:FUSEN_PASS}"},
                      {"type": "expect_url", "url": "/home"}]}},
        {"type": "cookie", "cookies": [{"name": "s", "value": "v"}]},
        {"type": "bearer", "bearer_token": "t"},
        {"type": "basic", "basic_auth": {"username": "u",
                                          "password": "p"}},
        {"type": "header", "headers": {"X-Key": "v"}},
    ):
        assert auth_config_from_dict(auth).type == auth["type"]


def test_worker_uses_per_scan_profile_and_checks(monkeypatch, tmp_path):
    import cloud.worker.scanner_runner as sr

    monkeypatch.setattr(
        sr, "get_settings",
        lambda: SimpleNamespace(
            dast_profile="normal",
            ollama_host="", llm_enabled=False, airgap=False,
        ),
    )
    cfg = sr._build_dast_config(
        tmp_path,
        scan_config={
            "profile": "normal",
            "enabled_checks": ["sqli", "xss"],
        },
    )
    assert cfg.profile == "normal"
    assert cfg.profile_enabled_checks == ["sqli", "xss"]


def test_community_worker_accepts_per_scan_auth(monkeypatch):
    import cloud.worker.scanner_runner as sr

    monkeypatch.setattr(
        "cloud.settings.get_settings",
        lambda: SimpleNamespace(
            secret_key="y" * 40, scanner_mode="community",
            auth_config_path="",
        ),
    )
    stored = seal_scan_config({
        "auth": {"type": "bearer", "bearer_token": "token123"},
    })
    auth = sr._load_auth_config(stored)
    assert auth is not None
    assert auth.type == "bearer"
    assert auth.bearer_token == "token123"
