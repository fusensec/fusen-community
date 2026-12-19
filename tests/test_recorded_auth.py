"""Recorded auth type + mandatory success indicator."""
import pytest
from core.exceptions import ConfigError
from dast.auth import auth_config_from_dict, load_auth_config

STEPS = [
    {"type": "navigate", "url": "https://app.example.com/login"},
    {"type": "fill", "selector": "#uid", "value": "test"},
    {"type": "fill", "selector": "#passw", "value": "${env:FUSEN_PASS}"},
    {"type": "click", "selector": "input[name=\"btnSubmit\"]"},
    {"type": "expect_url", "url": "/dashboard"},
]


def test_recorded_gui_password_substituted():
    cfg = auth_config_from_dict({"type": "recorded", "login": {
        "steps": STEPS, "success": {"url_contains": "/dashboard"},
        "password": "s3cret"}})
    assert cfg.type == "recorded"
    assert cfg.login.steps[2].value == "s3cret"
    assert cfg.login.success_url_contains == "/dashboard"


def test_recorded_success_derived_from_expect_url(monkeypatch):
    monkeypatch.setenv("FUSEN_PASS", "envpass")
    cfg = auth_config_from_dict({"type": "recorded", "login": {"steps": STEPS}})
    assert cfg.login.success_url_contains == "/dashboard"
    assert cfg.login.steps[2].value == "envpass"


def test_recorded_missing_success_raises(monkeypatch):
    monkeypatch.setenv("FUSEN_PASS", "x")
    steps = [s for s in STEPS if s["type"] != "expect_url"]
    with pytest.raises(ConfigError, match="success"):
        auth_config_from_dict({"type": "recorded", "login": {"steps": steps}})


def test_recorded_missing_steps_raises():
    with pytest.raises(ConfigError, match="steps"):
        auth_config_from_dict({"type": "recorded", "login": {}})


def test_form_missing_success_raises():
    with pytest.raises(ConfigError, match="success"):
        auth_config_from_dict({"type": "form", "login": {
            "url": "https://app.example.com/login",
            "fields": {"username": "u", "password": "p"}}})


def test_recorded_yaml(tmp_path, monkeypatch):
    monkeypatch.setenv("FUSEN_PASS", "yamlpass")
    p = tmp_path / "auth.yaml"
    p.write_text(
        "auth:\n  type: recorded\n  login:\n"
        "    success: {url_contains: /home}\n    steps:\n"
        "      - {type: navigate, url: 'https://x/login'}\n"
        "      - {type: fill, selector: '#passw', value: '${env:FUSEN_PASS}'}\n",
        encoding="utf-8")
    cfg = load_auth_config(p)
    assert cfg.login.steps[1].value == "yamlpass"
