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
    return redis_sync.from_url(
        get_settings().redis_url,
        socket_connect_timeout=5,
        socket_timeout=5,
        retry_on_timeout=False,
    )


def _queue() -> Queue:
    return Queue(get_settings().rq_queue_name, connection=_redis())


def enqueue_scan(scan_id: str, scan_type: str | None = None) -> str:
    from cloud.worker.jobs import run_scan

    name = (scan_type or "scanner").lower()
    if name not in QUEUES:
        name = "scanner"
    job = Queue(name, connection=_redis()).enqueue(
        run_scan,
        scan_id,
        job_timeout=_JOB_TIMEOUT,
        result_ttl=_RESULT_TTL,
        failure_ttl=_RESULT_TTL,
        job_id=f"scan-{scan_id}",
    )
    return job.id


QUEUES = (
    "scanner", "sast", "dast", "sca", "secrets",
    "combined", "image", "iac",
)
_CONCURRENCY_KEY = "scanner:worker_concurrency"
_DEFAULT_CONCURRENCY = 1


def _qkey(queue: str) -> str:
    return f"{_CONCURRENCY_KEY}:{queue}"


def set_worker_concurrency(count: int, queue: str = "scanner") -> int:
    """Persist desired worker count for a queue in Redis."""
    value = max(1, min(int(count), 16))
    _redis().set(_qkey(queue), value)
    return value


def get_worker_concurrency(queue: str = "scanner") -> int | None:
    """Return admin-set concurrency for a queue, or None for env default."""
    try:
        raw = _redis().get(_qkey(queue))
        return int(raw) if raw is not None else None
    except Exception:
        return None


def all_worker_concurrency() -> dict[str, int]:
    """Desired concurrency for every managed queue.

    Community and Trial are fixed at 1 worker per queue (8 total); only
    Enterprise honours env overrides or Redis runtime changes.
    """
    try:
        from cloud.settings import get_settings
        settings = get_settings()
        if getattr(settings, "scanner_mode", "") != "enterprise":
            return {q: 1 for q in QUEUES}
    except Exception:
        return {q: 1 for q in QUEUES}
    out = {}
    for q in QUEUES:
        value = get_worker_concurrency(q)
        if value is None:
            try:
                from cloud.settings import get_settings
                value = max(1, min(int(get_settings().worker_concurrency), 16))
            except Exception:
                value = _DEFAULT_CONCURRENCY
        out[q] = value
    return out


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

def queue_depths() -> dict[str, int]:
    """Pending job count for each managed queue."""
    out = {}
    for name in QUEUES:
        try:
            out[name] = len(Queue(name, connection=_redis()))
        except Exception:
            out[name] = 0
    return out

