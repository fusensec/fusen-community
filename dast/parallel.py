"""Bounded concurrency helpers for the DAST pipeline.

Phase 1 parallelism keeps the existing check interface intact: checks are
still plain ``async run(page, context, url, target_host)`` callables. This
module only adds a semaphore and an optional shared rate-limiter so a
batch of independent checks can run concurrently without flooding a
target.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Awaitable, Callable, Iterable, List, Optional, TypeVar

logger = logging.getLogger(__name__)

T = TypeVar("T")


async def gather_limited(
    factories: Iterable[Callable[[], Awaitable[T]]],
    *,
    limit: int = 4,
    rate=None,
) -> List[Optional[T]]:
    """Run awaitables concurrently, at most ``limit`` at a time.

    Each factory is called inside the semaphore so no coroutine is created
    prematurely. Exceptions are logged and converted to ``None`` — callers
    already treat a failed check as "no findings".
    """
    sem = asyncio.Semaphore(max(1, int(limit)))

    async def run(factory: Callable[[], Awaitable[T]]) -> Optional[T]:
        async with sem:
            if rate is not None:
                try:
                    await rate.acquire()
                except Exception:
                    pass
            try:
                return await factory()
            except Exception as e:
                logger.debug("parallel task failed: %s", e)
                return None

    return list(await asyncio.gather(*(run(f) for f in factories)))


def chunked(items: List[T], size: int) -> Iterable[List[T]]:
    """Yield successive chunks of at most ``size`` items."""
    for i in range(0, len(items), size):
        yield items[i:i + size]
