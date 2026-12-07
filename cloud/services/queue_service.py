"""RQ-backed scan queue."""
from __future__ import annotations

import logging
from typing import Optional

import redis as redis_sync
from rq import Queue
from rq.job import Job

from cloud.settings import get_settings

logger = logging.getLogger(__name__)

_JOB_TIMEOUT = 60 * 60 * 2
_RESULT_TTL = 60 * 60 * 24


def _redis() -> redis_sync.Redis:
    return redis_sync.from_url(get_settings().redis_url)


def _queue() -> Queue:
    return Queue(get_settings().rq_queue_name, connection=_redis())


def enqueue_scan(scan_id: str) -> str:
    from cloud.worker.jobs import run_scan

    job = _queue().enqueue(
        run_scan,
        scan_id,
        job_timeout=_JOB_TIMEOUT,
        result_ttl=_RESULT_TTL,
        failure_ttl=_RESULT_TTL,
        job_id=f"scan-{scan_id}",
    )
    return job.id


def queue_length() -> int:
    try:
        return len(_queue())
    except Exception:
        return 0


def worker_count() -> int:
    """Return the number of live RQ workers registered in Redis."""
    try:
        from rq import Worker
        workers = Worker.all(connection=_redis())
        return len(list(workers))
    except Exception:
        return 0


def queue_position(scan_id: str) -> Optional[int]:
    try:
        job = Job.fetch(f"scan-{scan_id}", connection=_redis())
        return job.get_position()
    except Exception:
        return None


def running_job() -> Optional[dict]:
    try:
        q = _queue()
        ids = q.started_job_registry.get_job_ids()
        if not ids:
            return None
        job = Job.fetch(ids[0], connection=_redis())
        started = getattr(job, "started_at", None)
        return {
            "job_id": job.id,
            "scan_id": (job.args[0] if job.args else ""),
            "started_at": started.isoformat() if started else None,
        }
    except Exception:
        return None


def record_duration(scan_type: str, seconds: float) -> None:
    try:
        r = _redis()
        key = f"scan:avg:{scan_type}"
        r.lpush(key, seconds)
        r.ltrim(key, 0, 19)
        r.expire(key, 60 * 60 * 24 * 7)
    except Exception as e:
        logger.debug("record_duration failed: %s", e)


def average_duration(scan_type: str) -> Optional[float]:
    try:
        r = _redis()
        vals = r.lrange(f"scan:avg:{scan_type}", 0, -1)
        if not vals:
            return None
        nums = [float(v) for v in vals]
        return sum(nums) / len(nums)
    except Exception:
        return None


def eta_seconds(scan_type: str, ahead: int) -> int:
    avg = average_duration(scan_type)
    if avg is None:
        avg = {
            "sast": 90.0, "dast": 300.0, "combined": 600.0,
            "sca": 60.0, "secrets": 60.0,
        }.get(scan_type, 180.0)
    return int(avg * max(ahead, 1))
