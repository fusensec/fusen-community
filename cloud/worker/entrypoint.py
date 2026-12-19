"""Worker supervisor.

Reads per-queue desired concurrency from Redis (admin API) with
SCANNER_WORKER_CONCURRENCY as the fallback, and spawns/stops worker
subprocesses to match. The application balances workers across queues.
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

_EDITION = "community"


def _verify_edition() -> None:
    """Refuse to run this edition under a different SCANNER_MODE."""
    import os
    mode = os.environ.get("SCANNER_MODE", "").strip().lower()
    if mode and mode != _EDITION:
        raise RuntimeError(
            f"This build is Fusen {_EDITION}, but SCANNER_MODE={mode!r}. "
            f"Set SCANNER_MODE={_EDITION!r} or deploy the {mode} edition."
        )

from cloud.services import queue_service   # noqa: E402

logger = logging.getLogger("cloud.worker.supervisor")

POLL_INTERVAL_SECONDS = 15
MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 16


@dataclass
class WorkerProc:
    pid: int
    proc: subprocess.Popen
    started_at: float
    queue: str


def _spawn_worker(queue: str) -> WorkerProc:
    proc = subprocess.Popen(
        [sys.executable, "-m", "cloud.worker.single_worker", queue],
        stdout=sys.stdout,
        stderr=sys.stderr,
        env=os.environ.copy(),
    )
    logger.info("Spawned %s worker pid=%d", queue, proc.pid)
    return WorkerProc(pid=proc.pid, proc=proc, started_at=time.time(), queue=queue)


def _graceful_stop(w: WorkerProc, timeout: float = 30.0) -> None:
    logger.info("Stopping %s worker pid=%d ...", w.queue, w.pid)
    try:
        w.proc.terminate()
    except Exception:
        pass
    try:
        w.proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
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
    _verify_edition()
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    logger.info(
        "Worker supervisor starting (poll every %ds, %d queues)",
        POLL_INTERVAL_SECONDS, len(queue_service.QUEUES),
    )

    pools: dict[str, list[WorkerProc]] = {
        q: [] for q in queue_service.QUEUES
    }
    last: dict[str, int] = {}

    while not _shutdown:
        desired = queue_service.all_worker_concurrency()
        for queue in queue_service.QUEUES:
            target = max(
                MIN_CONCURRENCY,
                min(int(desired.get(queue, 1)), MAX_CONCURRENCY),
            )
            if target != last.get(queue):
                logger.info("Queue %s desired workers: %d", queue, target)
                last[queue] = target

            alive = []
            for w in pools[queue]:
                if w.proc.poll() is None:
                    alive.append(w)
                else:
                    logger.warning(
                        "%s worker pid=%d exited; respawning", queue, w.pid,
                    )
            pools[queue] = alive
            current = len(alive)
            if current < target:
                for _ in range(target - current):
                    try:
                        pools[queue].append(_spawn_worker(queue))
                    except Exception as exc:
                        logger.error("Spawn %s failed: %s", queue, exc)
                        break
            elif current > target:
                for _ in range(current - target):
                    _graceful_stop(pools[queue].pop())

        slept = 0.0
        while slept < POLL_INTERVAL_SECONDS and not _shutdown:
            chunk = min(1.0, POLL_INTERVAL_SECONDS - slept)
            time.sleep(chunk)
            slept += chunk

    for queue, procs in pools.items():
        for w in procs:
            _graceful_stop(w)
    logger.info("Retention/queue supervisor stopped")


if __name__ == "__main__":
    main()
