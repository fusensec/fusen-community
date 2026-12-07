"""Token-bucket rate limiter shared by DAST components.

Without a limiter, the crawler, injectors, and API walkers fire
requests as fast as the network allows. Against a production
target that is a denial-of-service in disguise.

Design
------
A single ``RateLimiter`` instance is created per scan and passed
to every component that issues requests. Callers call
``await limiter.acquire()`` before each outbound request. The
limiter is a classic token bucket: it refills at
``rate_per_second`` tokens per second, up to ``burst``. Acquiring
a token blocks until one is available.

The limiter is process-wide and async-safe. It is not shared
across processes.

Configuration
-------------
``rate_per_second`` and ``burst`` come from the DAST config:

    crawl:
      requests_per_second: 5.0
      request_burst: 10

Defaults assume a single scan against a single target. Raise for
performance testing against a lab, lower for production targets.
"""
from __future__ import annotations

import asyncio
import logging
import time

logger = logging.getLogger(__name__)


class RateLimiter:
    """Async token bucket. Safe to share across coroutines."""

    def __init__(
        self,
        rate_per_second: float = 5.0,
        burst: int = 10,
    ) -> None:
        self.rate = max(0.1, float(rate_per_second))
        self.burst = max(1, int(burst))
        self._tokens = float(self.burst)
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    # ----------------------------------------------------------------
    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_refill
        if elapsed <= 0:
            return
        self._tokens = min(
            self.burst,
            self._tokens + elapsed * self.rate,
        )
        self._last_refill = now

    # ----------------------------------------------------------------
    async def acquire(self, tokens: int = 1) -> None:
        """Block until ``tokens`` are available, then consume them.

        Sleeps in short intervals so a burst of waiters is served
        in the order they arrive. Uses ``min(wait, 5.0)`` to avoid
        a single long sleep delaying a queued shutdown signal.
        """
        want = max(1, int(tokens))
        async with self._lock:
            while True:
                self._refill()
                if self._tokens >= want:
                    self._tokens -= want
                    return
                deficit = want - self._tokens
                wait = deficit / self.rate
                await asyncio.sleep(min(wait, 5.0))

    # ----------------------------------------------------------------
    def try_acquire(self, tokens: int = 1) -> bool:
        """Non-blocking variant. Returns True if the tokens were
        consumed, False otherwise. For best-effort paths that can
        skip work when the limiter is saturated.
        """
        want = max(1, int(tokens))
        self._refill()
        if self._tokens >= want:
            self._tokens -= want
            return True
        return False

    # ----------------------------------------------------------------
    @property
    def available(self) -> float:
        """Current token count. Diagnostics only."""
        self._refill()
        return self._tokens