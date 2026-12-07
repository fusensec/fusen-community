"""Single RQ worker subprocess."""
from __future__ import annotations

import logging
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

    s = get_settings()
    conn = Redis.from_url(s.redis_url)

    for i in range(30):
        try:
            conn.ping()
            break
        except Exception:
            time.sleep(2)

    q = Queue(s.rq_queue_name, connection=conn)
    w = Worker([q], connection=conn, worker_ttl=420)
    logger.info("Subprocess worker starting (pid=%d)", w.pid if hasattr(w, "pid") else 0)
    w.work(max_jobs=None, burst=False)


if __name__ == "__main__":
    main()
