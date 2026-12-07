"""Rich-based logging setup shared by both scanners.

Silences noisy HTTP loggers that would otherwise spam the console
during LLM calls (httpx, httpcore, ollama).

Also silences scan-internal loggers (crawler, dynamic tester, LLM
analyzer) unless ``--verbose`` is passed. In normal mode the
progress reporter is the only thing the user sees; in verbose
mode all DEBUG lines flow through.

Markup
------
``RichHandler`` is configured with ``markup=False``. Without this,
Rich parses every log message as markup and interprets bracket
syntax as a style tag:

  - ``[Errno 11002] getaddrinfo failed``  → MarkupError
  - ``[CWE-79] XSS``                      → MarkupError
  - ``reports\\dast_report.…`` (Windows)   → MarkupError
  - any JSON snippet with ``[…]``          → MarkupError

The failure is caught by the logging module and printed as a
"--- Logging error ---" traceback that points at the *original*
exception (a Playwright error, an HTTP error, etc.) and buries
the real cause. Disabling markup eliminates the entire class of
failure. Colors still come from the ``RichHandler`` level
formatting, which does not use markup.
"""
from __future__ import annotations

import logging

from rich.console import Console
from rich.logging import RichHandler


console = Console()


# Loggers that are always silenced, even in verbose mode.
_ALWAYS_NOISY = (
    "httpx",
    "httpcore",
    "urllib3",
    "ollama",
)

# Loggers silenced unless --verbose is passed. These are the
# modules that produce per-item DEBUG output that would otherwise
# drown out the progress bar.
_VERBOSE_ONLY = (
    "dast.injectors.dynamic_tester",
    "dast.browser.crawler",
    "dast.checks",
    "dast.reporting",
    "sast.analyzers.llm_analyzer",
    "sast.runners.semgrep_runner",
    "sast.runners.trivy_runner",
    "sast.runners.gitleaks_runner",
)


def setup_logging(verbose: bool = False) -> None:
    """Configure root logging once at process start."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(
            console=console,
            rich_tracebacks=True,
            markup=False,          # <-- NEW: never parse log text as markup
        )],
    )

    # Always silence the HTTP/tracing layers.
    for name in _ALWAYS_NOISY:
        logging.getLogger(name).setLevel(logging.WARNING)

    # Silence scan-internal modules unless the user asked for them.
    if not verbose:
        for name in _VERBOSE_ONLY:
            logging.getLogger(name).setLevel(logging.WARNING)