"""RQ job functions."""
from __future__ import annotations

import asyncio
import logging

logger = logging.getLogger(__name__)


def run_scan(scan_id: str) -> None:
    """Synchronous entry point called by the RQ worker.

    Each job runs in its own event loop. RQ workers process one
    job at a time, so this is safe.
    """
    from cloud.worker.runner import execute_scan

    asyncio.run(execute_scan(scan_id))
