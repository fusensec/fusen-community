"""Authenticated DAST scanning.

Everything needed to make the crawler run against an authenticated
session:

  * ``AuthConfig``        describes how to authenticate
  * ``load_auth_config``  loads the YAML file with env expansion
  * ``auth_config_from_dict`` builds a config from a per-scan UI payload
  * ``Authenticator``     runs the login flow before the crawl starts
  * ``StepConfig``        one scripted browser step in a login flow

The config file is passed per-scan via ``--auth-config``. Bulk DAST
runs are unauthenticated by design and reject the flag.
"""
from .config import (
    AuthConfig,
    CookieConfig,
    LoginConfig,
    auth_config_from_dict,
    load_auth_config,
)
from .steps import StepConfig, StepExecutor
from .authenticator import Authenticator

__all__ = [
    "AuthConfig",
    "CookieConfig",
    "LoginConfig",
    "load_auth_config",
    "auth_config_from_dict",
    "StepConfig",
    "StepExecutor",
    "Authenticator",
]