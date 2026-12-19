"""Scheduler: due-scan checks every minute, retention once a day.

Every tick (default 60s, ``SCANNER_SCHEDULER_INTERVAL_SECONDS``) enqueues
enabled scan schedules whose ``next_run_at`` has passed, so schedule times
are honoured to the minute. The retention pass runs once per day at
``SCANNER_RETENTION_HOUR_UTC`` (default 3) and can be disabled with
``SCANNER_RETENTION_ENABLED=false`` — disabling retention does NOT stop
scheduled scans.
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


async def run_due_schedules() -> None:
    """Enqueue enabled schedules whose next_run_at has passed."""
    from datetime import datetime, timezone
    from pathlib import Path as FsPath
    from sqlalchemy import select

    from cloud.services.cron import next_run
    from cloud.db.models.schedule import ScanSchedule
    from cloud.db.session import get_session_factory, init_engine
    from cloud.services import queue_service, scan_service

    init_engine()
    factory = get_session_factory()
    now = datetime.now(timezone.utc)
    async with factory() as db:
        rows = list((await db.execute(
            select(ScanSchedule).where(
                ScanSchedule.enabled.is_(True),
                ScanSchedule.next_run_at.isnot(None),
                ScanSchedule.next_run_at <= now,
            )
        )).scalars().all())
        for s in rows:
            try:
                source_type = "url" if s.scan_type in ("dast", "image") else "upload"
                meta = {
                    "repo_name": s.repo_name,
                    "filename": FsPath(s.target).name if source_type == "upload" else "",
                }
                scan = await scan_service.create_scan(
                    db, user_id=s.user_id, scan_type=s.scan_type,
                    source_type=source_type, source_ref=s.target,
                    source_meta=meta, scan_config=s.scan_config or {},
                    org_id=s.org_id,
                )
                queue_service.enqueue_scan(str(scan.id), s.scan_type)
                s.last_run_at = now
                s.next_run_at = next_run(s.cron)
                logger.info("Schedule %s enqueued scan %s", s.id, scan.id)
            except Exception as exc:
                logger.exception("Schedule %s failed: %s", s.id, exc)
        await db.commit()


def main() -> None:
    import os
    settings = get_settings()
    retention_enabled = bool(getattr(settings, "retention_enabled", True))
    hour_utc = int(getattr(settings, "retention_hour_utc", 3))
    interval = max(5, int(os.environ.get(
        "SCANNER_SCHEDULER_INTERVAL_SECONDS", "60")))

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    logger.info(
        "Scheduler started (due-scan check every %ds, retention %s at %02d:00 UTC)",
        interval, "on" if retention_enabled else "off", hour_utc,
    )
    last_retention_date = None
    while not _shutdown:
        try:
            asyncio.run(run_due_schedules())
        except Exception:
            logger.exception("Due-schedule check raised")
        now = datetime.now(timezone.utc)
        if (retention_enabled and now.hour == hour_utc
                and last_retention_date != now.date()):
            last_retention_date = now.date()
            try:
                asyncio.run(_run_once())
            except Exception:
                logger.exception("Retention run raised")
        slept = 0.0
        while slept < interval and not _shutdown:
            chunk = min(5.0, interval - slept)
            time.sleep(chunk)
            slept += chunk
    logger.info("Scheduler stopped")


if __name__ == "__main__":
    main()
