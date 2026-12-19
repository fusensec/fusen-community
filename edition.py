"""Edition identity guard (safe for the CLI: no cloud imports).

The runtime must not impersonate another edition via SCANNER_MODE. The
built-in EDITION constant is authoritative.
"""
from __future__ import annotations

import os

EDITION = "community"


def verify_edition() -> None:
    """Refuse to start when SCANNER_MODE claims a different edition."""
    mode = os.environ.get("SCANNER_MODE", "").strip().lower()
    if mode and mode != EDITION:
        raise RuntimeError(
            f"This build is Fusen {EDITION}, but SCANNER_MODE={mode!r}. "
            f"Set SCANNER_MODE={EDITION!r} or deploy the {mode} edition."
        )
