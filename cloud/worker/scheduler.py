"""Nightly retention scheduler.

Runs once per day at a configurable UTC hour. Everything is
idempotent — if the process dies mid-run, the next run picks up
where it left off (trials whose S3 deletions succeeded are gone;
the rest are retried).

Config:
  SCANNER_RETENTION_ENABLED=true        — set to false to disable
  SCANNER_RETENTION_HOUR_UTC=3          — hour of day (0–23)
"""
from __future__ import annotations

import asyncio
import logging
import signal
import sys
import time
from datetime import datetime, timedelta, timezone

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

from cloud.settings import get_settings  # noqa: E402

logger = logging.getLogger(__name__)

_shutdown = False


def _handle_signal(signum, frame):  # noqa: ARG001
    global _shutdown
    logger.info("Scheduler received signal %d, shutting down", signum)
    _shutdown = True


def _seconds_until_next_run(hour_utc: int) -> float:
    now = datetime.now(timezone.utc)
    target = now.replace(
        hour=hour_utc, minute=0, second=0, microsecond=0,
    )
    if target <= now:
        target += timedelta(days=1)
    return (target - now).total_seconds()


async def _run_once() -> None:
    from cloud.db.session import get_session_factory, init_engine
    from cloud.services.retention_service import run_retention

    init_engine()
    factory = get_session_factory()

    async with factory() as db:
        started = time.time()
        logger.info("Retention: starting pass")
        try:
            result = await run_retention(db, dry_run=False)
            logger.info(
                "Retention: pass complete in %.1fs — %s",
                time.time() - started, result.summary(),
            )
            for err in result.errors[:10]:
                logger.warning("Retention error: %s", err)
        except Exception:
            logger.exception("Retention: pass failed")


def main() -> None:
    settings = get_settings()
    enabled = bool(getattr(settings, "retention_enabled", True))
    hour_utc = int(getattr(settings, "retention_hour_utc", 3))

    if not enabled:
        logger.info(
            "Retention disabled by config. Sleeping forever."
        )
        while not _shutdown:
            time.sleep(60)
        return

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    logger.info(
        "Retention scheduler started (daily at %02d:00 UTC)", hour_utc,
    )

    while not _shutdown:
        wait = _seconds_until_next_run(hour_utc)
        logger.info(
            "Next retention run in %.1f hours", wait / 3600,
        )
        # Sleep in 30-second chunks so SIGTERM is handled promptly.
        slept = 0.0
        while slept < wait and not _shutdown:
            chunk = min(30.0, wait - slept)
            time.sleep(chunk)
            slept += chunk

        if _shutdown:
            break

        try:
            asyncio.run(_run_once())
        except Exception:
            logger.exception("Retention run raised")

    logger.info("Retention scheduler stopped")


if __name__ == "__main__":
    main()
