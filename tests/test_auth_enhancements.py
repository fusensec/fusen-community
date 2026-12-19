"""Easier form auth and worker auth behaviour."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

from dast.auth.authenticator import Authenticator
from dast.auth.config import AuthConfig


class _Locator:
    def __init__(self, matched: bool) -> None:
        self.matched = matched

    async def count(self) -> int:
        return 1 if self.matched else 0


class _Page:
    def __init__(self, matcher) -> None:
        self.matcher = matcher

    def locator(self, selector: str) -> _Locator:
        return _Locator(self.matcher(selector))


def _auth():
    return AuthConfig(type="form")


def test_field_roles():
    a = Authenticator(_auth())
    assert a._field_role("password") == "password"
    assert a._field_role("user_password") == "password"
    assert a._field_role("username") == "username"
    assert a._field_role("email") == "username"
    assert a._field_role("csrf_token") == ""


def test_password_resolved_by_type_not_name():
    a = Authenticator(_auth())

    def matcher(sel):
        return 'input[type="password"]' in sel and '[name=' not in sel

    sel = asyncio.run(a._find_field_selector(_Page(matcher), "password"))
    assert 'input[type="password"]' in sel
    assert '[name="password"]' not in sel


def test_username_resolved_by_type_not_name():
    a = Authenticator(_auth())

    def matcher(sel):
        return 'input[type="email"]' in sel and '[name=' not in sel

    sel = asyncio.run(a._find_field_selector(_Page(matcher), "username"))
    assert 'input[type="email"]' in sel
    assert '[name="username"]' not in sel


def test_exact_html_name_still_wins():
    a = Authenticator(_auth())

    def matcher(sel):
        return sel == '[name="txtUser"]'

    sel = asyncio.run(a._find_field_selector(_Page(matcher), "txtUser"))
    assert sel == '[name="txtUser"]'


def test_community_worker_uses_no_default_auth_config(monkeypatch):
    import cloud.worker.scanner_runner as sr

    monkeypatch.setattr(
        sr, "get_settings",
        lambda: SimpleNamespace(
            scanner_mode="community",
            auth_config_path="/etc/fusen/auth.yaml",
        ),
    )
    assert sr._load_auth_config() is None


