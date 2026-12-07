"""Worker supervisor.

Reads worker_concurrency from the database every 15 seconds and
spawns or kills RQ worker subprocesses to match. Changes made in
the admin UI take effect within one poll cycle.
"""
from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Optional

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

from cloud.settings import get_settings   # noqa: E402

logger = logging.getLogger("cloud.worker.supervisor")

POLL_INTERVAL_SECONDS = 15
MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 16


@dataclass
class WorkerProc:
    pid: int
    proc: subprocess.Popen
    started_at: float


def _read_desired_concurrency() -> int:
    try:
        import psycopg2
        s = get_settings()
        url = s.database_url.replace(
            "postgresql+asyncpg://", "postgresql://",
        )
        with psycopg2.connect(url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT worker_concurrency FROM global_trial_config "
                    "WHERE id = 1"
                )
                row = cur.fetchone()
                if row and row[0]:
                    v = int(row[0])
                    return max(MIN_CONCURRENCY, min(v, MAX_CONCURRENCY))
    except Exception as e:
        logger.warning(
            "Could not read worker_concurrency (%s); assuming 1", e,
        )
    return 1


def _spawn_worker() -> WorkerProc:
    proc = subprocess.Popen(
        [sys.executable, "-m", "cloud.worker.single_worker"],
        stdout=sys.stdout,
        stderr=sys.stderr,
        env=os.environ.copy(),
    )
    logger.info("Spawned worker subprocess pid=%d", proc.pid)
    return WorkerProc(pid=proc.pid, proc=proc, started_at=time.time())


def _graceful_stop(w: WorkerProc, timeout: float = 30.0) -> None:
    logger.info("Stopping worker pid=%d ...", w.pid)
    try:
        w.proc.terminate()
    except Exception:
        pass
    try:
        w.proc.wait(timeout=timeout)
        logger.info("Worker pid=%d stopped", w.pid)
    except subprocess.TimeoutExpired:
        logger.warning("Worker pid=%d did not stop; killing", w.pid)
        try:
            w.proc.kill()
        except Exception:
            pass


_shutdown = False


def _handle_signal(signum, frame):  # noqa: ARG001
    global _shutdown
    logger.info("Supervisor received signal %d; shutting down", signum)
    _shutdown = True


def main() -> None:
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    logger.info(
        "Worker supervisor starting (poll every %ds)",
        POLL_INTERVAL_SECONDS,
    )

    workers: list[WorkerProc] = []
    last_desired: Optional[int] = None

    while not _shutdown:
        desired = _read_desired_concurrency()
        if desired != last_desired:
            logger.info(
                "Desired concurrency: %d (was %s)",
                desired, last_desired if last_desired is not None else "?",
            )
            last_desired = desired

        alive: list[WorkerProc] = []
        for w in workers:
            rc = w.proc.poll()
            if rc is None:
                alive.append(w)
            else:
                logger.warning(
                    "Worker pid=%d exited with code %s; will respawn",
                    w.pid, rc,
                )
        workers = alive

        current = len(workers)
        if current < desired:
            for _ in range(desired - current):
                try:
                    workers.append(_spawn_worker())
                except Exception as e:
                    logger.error("Failed to spawn worker: %s", e)
                    break
        elif current > desired:
            for _ in range(current - desired):
                w = workers.pop()
                _graceful_stop(w)

        logger.debug("Pool: %d/%d workers alive", len(workers), desired)

        slept = 0.0
        while slept < POLL_INTERVAL_SECONDS and not _shutdown:
            chunk = min(1.0, POLL_INTERVAL_SECONDS - slept)
            time.sleep(chunk)
            slept += chunk

    logger.info("Supervisor stopping %d workers ...", len(workers))
    for w in workers:
        _graceful_stop(w, timeout=20.0)
    logger.info("Supervisor stopped")


if __name__ == "__main__":
    main()
