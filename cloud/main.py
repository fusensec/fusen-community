"""ASGI entry point.

Configures root logging at INFO level so app loggers (cloud.*,
services.*, etc.) emit to stdout alongside uvicorn's own logs.
"""
from __future__ import annotations

import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

from cloud.api.app import create_app  # noqa: E402

app = create_app()