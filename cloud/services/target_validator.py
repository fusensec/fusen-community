"""Validate DAST target URLs against a blocklist.

Prevents trial users from pointing the scanner at sensitive
targets (government, banks, social media, cloud metadata) that
would create legal liability for the operator.

Design
------
The blocklist supports two kinds of entries:

  * Exact hostname:  ``example.com``
  * Suffix match:    ``.gov`` (matches any hostname ending in ``.gov``)

Matching is case-insensitive and ignores the ``www.`` prefix.

Loopback and RFC1918 addresses are blocked by default. This can
be overridden by an admin for on-prem deployments that need to
scan internal targets.

The blocklist itself is a legal/SSRF control and fails CLOSED: if the
blocklist file is missing, validation raises ConfigError and no target
is accepted. Operators who deliberately want the legacy "allow all"
behaviour must opt in explicitly with FUSEN_ALLOW_UNRESTRICTED_TARGETS=1
(or by passing allow_unrestricted_targets=True to validate_target).
"""
from __future__ import annotations

import ipaddress
import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

try:
    from core.exceptions import ConfigError
except Exception:  # pragma: no cover - defensive when core is not importable
    ConfigError = ValueError  # type: ignore[misc, assignment]

logger = logging.getLogger(__name__)

_BLOCKLIST_PATH = Path(__file__).parent.parent / "data" / "dast_blocklist.txt"

# Explicit opt-out for the fail-closed blocklist check. Default is False:
# a missing blocklist is a configuration error, never a reason to allow
# every target (that would fail open for SSRF and create legal liability).
_ALLOW_UNRESTRICTED_ENV = "FUSEN_ALLOW_UNRESTRICTED_TARGETS"
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _unrestricted_enabled(explicit: bool | None = None) -> bool:
    """Resolve the allow_unrestricted_targets config flag (default False)."""
    if explicit is not None:
        return bool(explicit)
    return (
        os.environ.get(_ALLOW_UNRESTRICTED_ENV, "").strip().lower() in _TRUTHY
    )

_PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


class TargetRejected(Exception):
    """Raised when a DAST target is blocked."""

    def __init__(self, reason: str, category: str = "blocklist"):
        super().__init__(reason)
        self.reason = reason
        self.category = category


@lru_cache(maxsize=4)
def _load_blocklist(
    allow_unrestricted_targets: bool = False,
) -> tuple[set[str], list[str]]:
    """Return (exact_hosts, suffix_patterns).

    Fails closed: a missing blocklist raises ConfigError unless the
    operator has explicitly opted in to unrestricted targeting.
    """
    exact: set[str] = set()
    suffixes: list[str] = []

    if not _BLOCKLIST_PATH.exists():
        if allow_unrestricted_targets:
            logger.warning(
                "DAST blocklist not found at %s, but unrestricted targeting "
                "was explicitly enabled; allowing all targets (INSECURE opt-in).",
                _BLOCKLIST_PATH,
            )
            return exact, suffixes
        raise ConfigError(
            f"DAST blocklist not found at {_BLOCKLIST_PATH}. "
            "Refusing to scan with no blocklist: that would allow all targets. "
            f"Restore the blocklist file, or set {_ALLOW_UNRESTRICTED_ENV}=1 "
            "to explicitly opt in to unrestricted targeting."
        )

    for raw in _BLOCKLIST_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("."):
            suffixes.append(line.lower())
        else:
            exact.add(line.lower())

    logger.info(
        "DAST blocklist loaded: %d exact, %d suffix patterns",
        len(exact), len(suffixes),
    )
    return exact, suffixes


def _normalize_host(hostname: str) -> str:
    h = (hostname or "").lower().strip().rstrip(".")
    if h.startswith("www."):
        h = h[4:]
    return h


def _matches_suffix(host: str, suffixes: Iterable[str]) -> str | None:
    for s in suffixes:
        if host == s.lstrip("."):
            return s
        if host.endswith(s):
            return s
    return None


def validate_target(
    url: str,
    *,
    allow_private: bool = False,
    allow_unrestricted_targets: bool | None = None,
) -> None:
    """Validate a DAST target URL.

    Raises ``TargetRejected`` with a human-readable reason if the
    URL should not be scanned. Returns None if the URL is allowed.

    ``allow_unrestricted_targets`` defaults to None, which resolves to the
    ``FUSEN_ALLOW_UNRESTRICTED_TARGETS`` environment flag (default False).
    Passing True/False explicitly overrides that flag, e.g. in tests.
    """
    if not url:
        raise TargetRejected("URL is required.", "invalid")

    try:
        parsed = urlparse(url)
    except Exception:
        raise TargetRejected("Could not parse URL.", "invalid")

    if parsed.scheme not in ("http", "https"):
        raise TargetRejected(
            "URL must use http:// or https://", "invalid",
        )

    hostname = parsed.hostname
    if not hostname:
        raise TargetRejected("URL has no hostname.", "invalid")

    host = _normalize_host(hostname)

    # --- IP address checks -------------------------------------
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if not allow_private:
            for net in _PRIVATE_NETWORKS:
                if ip in net:
                    raise TargetRejected(
                        f"Scanning private or loopback addresses "
                        f"({ip}) is not allowed.",
                        "private_ip",
                    )

    # --- Hostname checks ---------------------------------------
    # Fails closed if the blocklist is missing, unless the operator
    # explicitly opted in to unrestricted targeting.
    exact, suffixes = _load_blocklist(
        _unrestricted_enabled(allow_unrestricted_targets)
    )

    if host in exact:
        raise TargetRejected(
            f"Target '{host}' is on the do-not-scan list.",
            "blocklist_exact",
        )

    suffix_hit = _matches_suffix(host, suffixes)
    if suffix_hit:
        raise TargetRejected(
            f"Target '{host}' matches blocked pattern "
            f"'{suffix_hit}'.",
            "blocklist_suffix",
        )

    # Bare TLD-style block (e.g. someone submits "gov" without a dot)
    if "." not in host:
        raise TargetRejected(
            f"Target '{host}' is not a valid hostname.",
            "invalid",
        )


def is_private_target(url: str) -> bool:
    """Return True if the URL points at a private/loopback address."""
    try:
        parsed = urlparse(url)
        host = _normalize_host(parsed.hostname or "")
        ip = ipaddress.ip_address(host)
    except (ValueError, Exception):
        return False
    for net in _PRIVATE_NETWORKS:
        if ip in net:
            return True
    return False
