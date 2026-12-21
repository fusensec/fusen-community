"""Auth success indicators with stray whitespace must still pass.

Regression: form auth reached /bank/main.jsp but verification said
the URL did not contain '/bank/main.jsp' -- a trailing space /
invisible character in the GUI Success URL failed the substring
check and the scan ran anonymous.
"""
import asyncio

from dast.auth.authenticator import Authenticator
from dast.auth.config import auth_config_from_dict
from dast.auth.steps import parse_steps


def _form_config(success):
    return auth_config_from_dict({
        "type": "form",
        "login": {
            "url": "https://testfire.net/login.jsp",
            "fields": {"uid": "jsmith"},
            "success": success,
        },
    })


def test_success_url_whitespace_cleaned_at_parse():
    cfg = _form_config({"url_contains": "  /bank/main.jsp \u200b"})
    assert cfg.login.success_url_contains == "/bank/main.jsp"


def test_success_selector_whitespace_cleaned_at_parse():
    cfg = _form_config({"selector": "  #logout \ufeff"})
    assert cfg.login.success_selector == "#logout"


def test_expect_url_step_url_cleaned_at_parse():
    steps = parse_steps([
        {"type": "expect_url", "url": " /bank/main.jsp "},
        {"type": "fill", "selector": " #uid ", "value": " jsmith "},
    ])
    assert steps[0].url == "/bank/main.jsp"
    assert steps[1].selector == "#uid"
    # Fill values are meaningful: never stripped.
    assert steps[1].value == " jsmith "


class _Page:
    url = "https://testfire.net/bank/main.jsp"

    async def wait_for_selector(self, selector, timeout=None):
        assert selector == "#logout"
        return object()


def test_verify_passes_despite_whitespace_bypassing_parser():
    cfg = _form_config({"url_contains": "/bank/main.jsp"})
    # Simulate a config built directly, bypassing parse-time cleaning.
    cfg.login.success_url_contains = " /bank/main.jsp\u200b "
    cfg.login.success_selector = " #logout "
    auth = Authenticator(cfg)
    asyncio.run(auth.verify(_Page()))  # must not raise
