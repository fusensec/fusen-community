"""Scanner runners shared between SAST and DAST.

Only runners that operate on the same binary / DB / finding shape
from both pipelines live here. Semgrep and Gitleaks stay under
``sast/runners/`` because DAST has no use for them.
"""
from .trivy_runner import (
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