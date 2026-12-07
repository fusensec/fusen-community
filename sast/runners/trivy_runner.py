"""Deprecated. TrivyRunner moved to ``shared.runners.trivy_runner``.

This shim re-exports the public symbols so existing imports
(``from sast.runners.trivy_runner import TrivyRunner``) keep
working. New code should import from ``shared.runners.trivy_runner``
directly. See ``shared/runners/trivy_runner.py`` for the current
implementation.
"""
from shared.runners.trivy_runner import (  # noqa: F401
    DEFAULT_DB_REPOSITORY,
    DEFAULT_JAVA_DB_REPOSITORY,
    TrivyRunner,
    _normalize_severity,
    find_trivy,
    trivy_install_help,
)

__all__ = [
    "TrivyRunner",
    "find_trivy",
    "trivy_install_help",
    "DEFAULT_DB_REPOSITORY",
    "DEFAULT_JAVA_DB_REPOSITORY",
    "_normalize_severity",
]