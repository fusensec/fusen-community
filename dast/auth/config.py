"""Auth config schema and loader.

The auth config describes how to authenticate a browser session
for one target. It is separate from ``dastconfig.yaml`` because:

  * It contains secrets (passwords, tokens, cookies) that should
    live in environment variables, not in a versioned config.
  * It is per-target. ``dastconfig.yaml`` is per-scanner.
  * It is only used for authenticated scans. Bulk scans and
    unauthenticated single scans do not need it.

Secret handling
---------------
Any string value in the config can use ``${env:NAME}`` to pull from
the process environment. If the variable is not set, the loader
raises ``ConfigError`` rather than passing an empty string through
— a silent empty password is much worse than a loud error.

Example::

    auth:
      type: form
      login:
        url: "https://app.example.com/login"
        fields:
          username: "${env:APP_USERNAME}"
          password: "${env:APP_PASSWORD}"
        success:
          url_contains: "/dashboard"
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from core.exceptions import ConfigError

from .steps import StepConfig, parse_steps

logger = logging.getLogger(__name__)

# success-strip-helpers: whitespace/zero-width chars pasted into a
# success URL or selector must not fail auth verification when the
# login actually reached the success page.
_ZERO_WIDTH_CHARS = "\u200b\u200c\u200d\ufeff"


def _clean_success_url(value) -> str:
    """Remove all whitespace/zero-width chars from a URL fragment."""
    return "".join(
        ch for ch in str(value or "")
        if not ch.isspace() and ch not in _ZERO_WIDTH_CHARS
    )


def _clean_success_selector(value) -> str:
    """Strip a selector's ends and remove zero-width chars."""
    return "".join(
        ch for ch in str(value or "") if ch not in _ZERO_WIDTH_CHARS
    ).strip()


# ====================================================================
# Supported auth types
# ====================================================================
_AUTH_TYPES = {
    "form",     # multi-step form login (covers MFA, SSO scripts)
    "recorded", # recorded steps are the login itself (extension/CLI)
    "cookie",   # pre-obtained session cookie injection
    "bearer",   # Authorization: Bearer <token>
    "basic",    # Authorization: Basic <base64>
    "header",   # arbitrary custom headers
}

# ====================================================================
# Environment expansion
# ====================================================================
_ENV_PATTERN = re.compile(
    r"\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}"
)


def _expand_env(value: str) -> str:
    """Expand ``${env:NAME}`` in a config string.

    Raises ``ConfigError`` if a referenced variable is not set.
    This is deliberate — an empty password silently substituted
    would produce a scan that looks like it succeeded while
    actually hitting the login failure page for the entire crawl.
    """
    if not isinstance(value, str) or "${env:" not in value:
        return value

    def _repl(m: re.Match) -> str:
        name = m.group(1)
        resolved = os.environ.get(name)
        if resolved is None:
            raise ConfigError(
                f"Environment variable {name!r} referenced in auth "
                f"config is not set."
            )
        return resolved

    return _ENV_PATTERN.sub(_repl, value)


def _expand_dict(raw: Dict[str, Any]) -> Dict[str, str]:
    """Expand env vars in every value of a str->str mapping."""
    out: Dict[str, str] = {}
    for k, v in (raw or {}).items():
        out[str(k)] = _expand_env(str(v))
    return out


# ====================================================================
# Schema
# ====================================================================
@dataclass
class CookieConfig:
    """A single injected cookie."""

    name: str = ""
    value: str = ""
    domain: str = ""
    path: str = "/"
    secure: bool = True
    http_only: bool = True
    same_site: str = "Strict"

    def to_playwright(self) -> Dict[str, Any]:
        """Return a Playwright ``context.add_cookies`` entry."""
        entry: Dict[str, Any] = {
            "name": self.name,
            "value": self.value,
            "path": self.path,
            "secure": self.secure,
            "httpOnly": self.http_only,
            "sameSite": self.same_site,
        }
        if self.domain:
            entry["domain"] = self.domain
        return entry


@dataclass
class LoginConfig:
    """Form-login configuration.

    ``fields`` are filled into the login form before submit.
    ``csrf`` is read from the login page (if present) and added as
    a hidden field. ``steps`` run after the initial submit and can
    script anything (TOTP prompt, SSO redirect, "remember me"
    click, etc.).

    At least one success indicator should be set. Without one, the
    crawler runs anyway but every page in the report should be
    treated as unverified.
    """

    url: str = ""
    method: str = "POST"
    fields: Dict[str, str] = field(default_factory=dict)
    csrf_selector: str = ""
    csrf_field: str = ""
    submit_selector: str = ""
    success_url_contains: str = ""
    success_selector: str = ""
    steps: List[StepConfig] = field(default_factory=list)


@dataclass
class AuthConfig:
    """Complete authentication description for one target.

    ``source_path`` is the file the config was loaded from. It is
    recorded on the scan summary so the report can name the config
    that was used.
    """

    type: str = ""
    login: Optional[LoginConfig] = None
    cookies: List[CookieConfig] = field(default_factory=list)

    # bearer
    bearer_token: str = ""
    header_name: str = "Authorization"

    # basic
    basic_username: str = ""
    basic_password: str = ""
    recorded_password: str = ""  # substituted for ${env:FUSEN_PASS} in recorded steps

    # header
    headers: Dict[str, str] = field(default_factory=dict)

    # Loaded from — populated by ``load_auth_config``.
    source_path: str = ""

    def is_configured(self) -> bool:
        return bool(self.type)


# ====================================================================
# Loader
# ====================================================================
def _parse_cookies(raw: Any) -> List[CookieConfig]:
    if not raw:
        return []
    if not isinstance(raw, list):
        raise ConfigError(
            "auth.cookies must be a list of cookie entries."
        )
    out: List[CookieConfig] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise ConfigError("Each auth.cookies entry must be a map.")
        name = str(entry.get("name", "")).strip()
        value = _expand_env(str(entry.get("value", "")))
        if not name:
            raise ConfigError("auth.cookies entry missing 'name'.")
        if not value:
            raise ConfigError(
                f"auth.cookies entry {name!r} has empty value."
            )
        out.append(CookieConfig(
            name=name,
            value=value,
            domain=str(entry.get("domain", "")).strip(),
            path=str(entry.get("path", "/")) or "/",
            secure=bool(entry.get("secure", True)),
            http_only=bool(entry.get("http_only", True)),
            same_site=str(entry.get("same_site", "Strict")),
        ))
    return out


def _parse_login(raw: Any) -> Optional[LoginConfig]:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ConfigError("auth.login must be a map.")
    url = _expand_env(str(raw.get("url", ""))).strip()
    if not url:
        raise ConfigError("auth.login.url is required.")
    success_raw = raw.get("success", {}) or {}
    steps = parse_steps(raw.get("steps", []) or [])
    success_url = _clean_success_url(success_raw.get("url_contains", ""))
    success_selector = _clean_success_selector(success_raw.get("selector", ""))
    if not success_url and not success_selector:
        # Extension recordings end with an expect_url step: use it.
        for step in steps:
            if step.type == "expect_url" and step.url:
                success_url = _clean_success_url(step.url)
    if not success_url and not success_selector:
        raise ConfigError(
            "auth.login.success is required for form/recorded auth: "
            "set success.url_contains (e.g. /dashboard) or "
            "success.selector so a failed login is never reported "
            "as authenticated."
        )
    return LoginConfig(
        url=url,
        method=str(raw.get("method", "POST")).upper(),
        fields=_expand_dict(raw.get("fields", {}) or {}),
        csrf_selector=str(raw.get("csrf_selector", "")).strip(),
        csrf_field=str(raw.get("csrf_field", "")).strip(),
        submit_selector=str(raw.get("submit_selector", "")).strip(),
        success_url_contains=success_url,
        success_selector=success_selector,
        steps=steps,
    )


def _parse_recorded(raw: Any, password: str) -> LoginConfig:
    """Recorded auth: steps ARE the login (navigate/fill/click...).

    The ${env:FUSEN_PASS} placeholder recorded by the extension is
    substituted with the supplied password (GUI field / YAML
    login.password, itself env-expandable). Without a supplied
    password, steps env expansion applies, so CLI users can export
    FUSEN_PASS. Success indicator is mandatory (or derived from a
    trailing expect_url step).
    """
    if not isinstance(raw, dict):
        raise ConfigError("auth.login must be a map when type=recorded.")
    raw_steps = raw.get("steps", []) or []
    if not raw_steps:
        raise ConfigError(
            "auth.login.steps is required when type=recorded "
            "(paste the extension/CLI recorded steps JSON)."
        )
    if password:
        substituted = []
        for entry in raw_steps:
            entry = dict(entry) if isinstance(entry, dict) else entry
            if isinstance(entry, dict) and isinstance(entry.get("value"), str):
                entry["value"] = entry["value"].replace(
                    "${env:FUSEN_PASS}", password)
            substituted.append(entry)
        steps = parse_steps(substituted)
    else:
        steps = parse_steps(raw_steps)  # expands ${env:FUSEN_PASS} or raises
    success_raw = raw.get("success", {}) or {}
    success_url = _clean_success_url(success_raw.get("url_contains", ""))
    success_selector = _clean_success_selector(success_raw.get("selector", ""))
    if not success_url and not success_selector:
        for step in steps:
            if step.type == "expect_url" and step.url:
                success_url = _clean_success_url(step.url)
    if not success_url and not success_selector:
        raise ConfigError(
            "auth.login.success is required for recorded auth: set "
            "success.url_contains (the extension records it as a "
            "trailing expect_url step) so a failed login is never "
            "reported as authenticated."
        )
    return LoginConfig(
        url="", steps=steps,
        success_url_contains=success_url,
        success_selector=success_selector,
    )


def _build_auth_config(
    auth: dict, source_path: str = "", label: str = "config",
) -> AuthConfig:
    """Validate a decoded auth mapping and build an ``AuthConfig``."""
    if not isinstance(auth, dict):
        raise ConfigError("Auth configuration must be a map.")

    auth_type = str(auth.get("type", "")).strip().lower()
    if not auth_type:
        raise ConfigError("auth.type is required.")
    if auth_type not in _AUTH_TYPES:
        raise ConfigError(
            f"Unsupported auth.type {auth_type!r}. "
            f"Valid: {', '.join(sorted(_AUTH_TYPES))}"
        )

    cfg = AuthConfig(type=auth_type, source_path=source_path)

    if auth_type == "form":
        cfg.login = _parse_login(auth.get("login", {}) or {})
        if cfg.login is None:
            raise ConfigError("auth.login is required when type=form.")

    elif auth_type == "recorded":
        login_raw = auth.get("login", {}) or {}
        password = _expand_env(str(
            login_raw.get("password", "") if isinstance(login_raw, dict) else ""
        ))
        cfg.recorded_password = password
        cfg.login = _parse_recorded(login_raw, password)

    elif auth_type == "cookie":
        cfg.cookies = _parse_cookies(auth.get("cookies", []))
        if not cfg.cookies:
            raise ConfigError(
                "auth.cookies is required when type=cookie."
            )

    elif auth_type == "bearer":
        token = _expand_env(str(auth.get("bearer_token", ""))).strip()
        if not token:
            raise ConfigError(
                "auth.bearer_token is required when type=bearer."
            )
        cfg.bearer_token = token
        cfg.header_name = str(
            auth.get("header_name", "Authorization")
        ).strip() or "Authorization"

    elif auth_type == "basic":
        cfg.basic_username = _expand_env(
            str(auth.get("basic_auth", {}).get("username", ""))
        ).strip()
        cfg.basic_password = _expand_env(
            str(auth.get("basic_auth", {}).get("password", ""))
        )
        if not cfg.basic_username or not cfg.basic_password:
            raise ConfigError(
                "auth.basic_auth.username and .password are "
                "required when type=basic."
            )

    elif auth_type == "header":
        headers = _expand_dict(auth.get("headers", {}) or {})
        if not headers:
            raise ConfigError(
                "auth.headers is required when type=header."
            )
        cfg.headers = headers

    logger.info(
        "Auth config loaded: type=%s from %s", cfg.type, label,
    )
    return cfg


def auth_config_from_dict(auth: dict) -> AuthConfig:
    """Build an ``AuthConfig`` from a per-scan UI payload."""
    if isinstance(auth, dict) and isinstance(auth.get("auth"), dict):
        auth = auth["auth"]
    return _build_auth_config(auth, label="per-scan UI config")


def load_auth_config(path: str | Path) -> AuthConfig:
    """Load an auth config file. Env vars are expanded in-place.

    Raises ``ConfigError`` on any structural problem so the CLI
    fails before the browser launches. A malformed auth config
    should never produce a successful-looking unauthenticated scan.
    """
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"Auth config not found: {path}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"Invalid YAML in {path}: {e}") from e

    auth = data.get("auth", {}) or {}
    if not isinstance(auth, dict):
        raise ConfigError("Top-level 'auth' key must be a map.")
    return _build_auth_config(auth, source_path=str(p.resolve()), label=p.name)