"""Minimal 5-field cron next-run calculation (UTC, stdlib only).

Supports ``*``, ``*/n``, ranges ``a-b``, steps on ranges ``a-b/n`` and
comma lists in each field: minute hour day-of-month month day-of-week
(0 and 7 = Sunday). Day-of-month/day-of-week use standard cron OR
semantics when both are restricted. Invalid expressions fall back to
daily 03:00 UTC so a bad schedule never crashes the scheduler.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

_BOUNDS = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]


def _parse_field(field: str, lo: int, hi: int) -> set[int]:
    values: set[int] = set()
    for part in field.split(","):
        part = part.strip()
        if not part:
            raise ValueError(field)
        step = 1
        if "/" in part:
            part, step_s = part.split("/", 1)
            step = int(step_s)
            if step <= 0:
                raise ValueError(field)
        if part == "*":
            start, end = lo, hi
        elif "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
        else:
            start = end = int(part)
        if not (lo <= start <= hi and lo <= end <= hi and start <= end):
            raise ValueError(field)
        values.update(range(start, end + 1, step))
    return values


def _parse(cron: str) -> list[set[int]] | None:
    parts = (cron or "").split()
    if len(parts) != 5:
        return None
    try:
        return [_parse_field(p, lo, hi) for p, (lo, hi) in zip(parts, _BOUNDS)]
    except (ValueError, TypeError):
        return None


def _matches(dt: datetime, fields: list[set[int]], dom_restricted: bool,
             dow_restricted: bool) -> bool:
    minute, hour, dom, month, dow = fields
    if dt.minute not in minute or dt.hour not in hour or dt.month not in month:
        return False
    cron_dow = (dt.weekday() + 1) % 7  # Mon=0..Sun=6 -> Sun=0..Sat=6
    dom_ok = dt.day in dom
    dow_ok = cron_dow in dow or (cron_dow == 0 and 7 in dow)
    if dom_restricted and dow_restricted:
        return dom_ok or dow_ok
    return dom_ok and dow_ok


def next_run(cron: str, now: datetime | None = None) -> datetime:
    """Next UTC minute matching ``cron`` after ``now`` (default: now)."""
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    fields = _parse(cron)
    if fields is None:
        nxt = now.replace(hour=3, minute=0, second=0, microsecond=0)
        return nxt + timedelta(days=1) if nxt <= now else nxt
    parts = cron.split()
    dom_restricted = parts[2] != "*"
    dow_restricted = parts[4] != "*"
    cand = now.replace(second=0, microsecond=0) + timedelta(minutes=1)
    # 4 years of minutes covers Feb-29 schedules; loop is cheap because
    # non-matching months/days are skipped in bulk below.
    limit = cand + timedelta(days=366 * 4)
    while cand <= limit:
        if cand.month not in fields[3]:
            cand = (cand.replace(day=1, hour=0, minute=0)
                    + timedelta(days=32)).replace(day=1)
            continue
        if _matches(cand, fields, dom_restricted, dow_restricted):
            return cand
        cand += timedelta(minutes=1)
    # Unreachable for valid expressions (e.g. Feb 30): daily fallback.
    nxt = now.replace(hour=3, minute=0, second=0, microsecond=0)
    return nxt + timedelta(days=1) if nxt <= now else nxt
