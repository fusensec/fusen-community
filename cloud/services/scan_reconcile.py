"""Stale RUNNING scan detection (pure, no DB/queue imports).

RQ kills a scan job at its 2-hour job_timeout
(cloud/services/queue_service.py). When that happens the worker never
runs its failure path, so without reconciliation the scan row stays
RUNNING forever while the worker sits idle. A RUNNING scan older than
the job timeout plus a grace margin therefore cannot still be alive.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

# Keep in sync with _JOB_TIMEOUT in cloud/services/queue_service.py.
JOB_TIMEOUT_SECONDS = 60 * 60 * 2
STALE_GRACE_SECONDS = 300
STALE_RUNNING_AFTER = timedelta(
    seconds=JOB_TIMEOUT_SECONDS + STALE_GRACE_SECONDS
)


def is_stale_running(status, started_at, now=None) -> bool:
    """True if a scan claims RUNNING but its job must already be dead."""
    value = getattr(status, "value", status)
    if str(value).lower() != "running" or started_at is None:
        return False
    now = now or datetime.now(timezone.utc)
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now - started_at > STALE_RUNNING_AFTER
