"""Token generation helpers."""
from __future__ import annotations

import secrets


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)
