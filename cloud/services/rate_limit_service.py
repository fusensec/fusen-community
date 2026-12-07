"""Redis-backed rate limiting.

Simple fixed-window counters. Enough for trial-phase abuse
protection; not intended for high-traffic production use.
"""
from __future__ import annotations

import logging

import redis.asyncio as aioredis

logger = logging.getLogger(__name__)


async def _check_window(
    redis: aioredis.Redis,
    key: str,
    limit: int,
    window_seconds: int,
) -> tuple[bool, int]:
    """Increment ``key``, set TTL on first hit, return (allowed, count)."""
    try:
        count = await redis.incr(key)
        if count == 1:
            await redis.expire(key, window_seconds)
        return count <= limit, int(count)
    except Exception as e:
        logger.error("Rate limit check failed: %s", e)
        # Fail open — a broken Redis should not lock out legitimate
        # users. Real abuse protection is the daily scan quota.
        return True, 0


async def check_signup_rate_limit(
    redis: aioredis.Redis, ip: str, limit_per_hour: int,
) -> tuple[bool, int]:
    if not ip:
        ip = "unknown"
    return await _check_window(
        redis, f"rl:signup:ip:{ip}", limit_per_hour, 3600,
    )


async def check_login_rate_limit(
    redis: aioredis.Redis, ip: str, limit_per_hour: int,
) -> tuple[bool, int]:
    if not ip:
        ip = "unknown"
    return await _check_window(
        redis, f"rl:login:ip:{ip}", limit_per_hour, 3600,
    )


async def check_email_rate_limit(
    redis: aioredis.Redis, email: str, limit_per_hour: int = 3,
) -> tuple[bool, int]:
    if not email:
        return True, 0
    return await _check_window(
        redis, f"rl:email:{email.lower()}", limit_per_hour, 3600,
    )
