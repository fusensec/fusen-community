"""Verify auth config loading and env expansion."""
import os
import pytest
from core.exceptions import ConfigError
from dast.auth import load_auth_config


def _write(tmp_path, content: str):
    p = tmp_path / "auth.yaml"
    p.write_text(content, encoding="utf-8")
    return p


def test_missing_file_raises(tmp_path):
    with pytest.raises(ConfigError):
        load_auth_config(tmp_path / "nope.yaml")


def test_missing_type_raises(tmp_path):
    p = _write(tmp_path, "auth:\n  login: {url: http://x}\n")
    with pytest.raises(ConfigError, match="auth.type"):
        load_auth_config(p)


def test_unknown_type_raises(tmp_path):
    p = _write(tmp_path, "auth:\n  type: magic\n")
    with pytest.raises(ConfigError, match="Unsupported auth.type"):
        load_auth_config(p)


def test_form_requires_url(tmp_path):
    p = _write(tmp_path, "auth:\n  type: form\n  login: {}\n")
    with pytest.raises(ConfigError, match="login.url"):
        load_auth_config(p)


def test_env_expansion_success(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_USERNAME", "alice")
    p = _write(
        tmp_path,
        """
auth:
  type: form
  login:
    url: http://x/login
    fields:
      username: ${env:APP_USERNAME}
    success: {url_contains: /dashboard}
""",
    )
    cfg = load_auth_config(p)
    assert cfg.login.fields["username"] == "alice"


def test_env_expansion_missing_raises(tmp_path):
    os.environ.pop("NOT_SET_ANYWHERE", None)
    p = _write(
        tmp_path,
        """
auth:
  type: form
  login:
    url: http://x/login
    fields:
      username: ${env:NOT_SET_ANYWHERE}
    success:
      url_contains: /dashboard
""",
    )
    with pytest.raises(ConfigError, match="NOT_SET_ANYWHERE"):
        load_auth_config(p)


def test_cookie_type_requires_cookies(tmp_path):
    p = _write(tmp_path, "auth:\n  type: cookie\n")
    with pytest.raises(ConfigError, match="cookies"):
        load_auth_config(p)


def test_bearer_requires_token(tmp_path):
    p = _write(tmp_path, "auth:\n  type: bearer\n")
    with pytest.raises(ConfigError, match="bearer_token"):
        load_auth_config(p)


def test_unsupported_step_type_raises(tmp_path):
    p = _write(
        tmp_path,
        """
auth:
  type: form
  login:
    url: http://x/login
    fields: {u: a, p: b}
    success: {url_contains: /dashboard}
    steps:
      - type: teleport
""",
    )
    with pytest.raises(ConfigError, match="teleport"):
        load_auth_config(p)