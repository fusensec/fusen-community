"""Single RQ worker subprocess for a named queue."""
from __future__ import annotations

import logging
import sys
import time

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

from cloud.settings import get_settings   # noqa: E402

logger = logging.getLogger("cloud.worker.single")


def main() -> None:
    from redis import Redis
    from rq import Queue, Worker
    from cloud.services import queue_service

    s = get_settings()
    conn = Redis.from_url(s.redis_url)
    for _ in range(30):
        try:
            conn.ping()
            break
        except Exception:
            time.sleep(2)

    name = sys.argv[1] if len(sys.argv) > 1 else "scanner"
    if name not in queue_service.QUEUES:
        name = "scanner"
    q = Queue(name, connection=conn)
    w = Worker([q], connection=conn, worker_ttl=420)
    logger.info("Queue=%s subprocess worker starting pid=%s", name, w.pid)
    w.work(max_jobs=None, burst=False)


if __name__ == "__main__":
    main()
