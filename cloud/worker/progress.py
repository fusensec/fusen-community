"""DB-backed progress writer."""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.db.models.scan_progress import ScanProgress

logger = logging.getLogger(__name__)


async def set_progress(
    db: AsyncSession,
    scan_id: UUID,
    stage: str,
    current: int = 0,
    total: int = 100,
    message: str = "",
    findings_so_far: int = 0,
) -> None:
    row = (
        await db.execute(
            select(ScanProgress).where(ScanProgress.scan_id == scan_id)
        )
    ).scalar_one_or_none()
    if row is None:
        row = ScanProgress(scan_id=scan_id)
        db.add(row)
    row.stage = stage
    row.current = current
    row.total = total
    row.message = message[:500]
    row.findings_so_far = findings_so_far
    row.updated_at = datetime.now(timezone.utc)
    await db.flush()


class DbProgressReporter:
    """Progress reporter that writes to ``scan_progress``.

    Designed to be called from a worker thread
    (``asyncio.to_thread``) while an event loop runs in the main
    thread. Uses ``run_coroutine_threadsafe`` to schedule async DB
    writes on the loop and throttles them so we do not hammer the
    database.

    ``current`` is always written as an integer percentage 0-100 so
    the frontend can render the bar directly. When the total is
    unknown (unlimited DAST crawl, indeterminate SAST stages), the
    reporter asymptotes toward 95 so the bar keeps moving without
    lying about completion.

    Interface parity with ``core.progress.ProgressReporter``
    --------------------------------------------------------
    The SAST and DAST orchestrators were originally written against
    ``core.progress.ProgressReporter`` and call
    ``progress.start(stage, total=None, count_only=False, detail="")``
    and ``progress.start("...", count_only=True)``. The DB-backed
    reporter must accept the full signature — a missing ``detail``
    or ``count_only`` keyword raises ``TypeError`` at the first
    orchestrator call, which aborted every SAST scan at the
    ``Reachability`` phase and every DAST scan at the ``Crawling``
    phase.

    ``count_only`` is accepted and ignored. The DB schema stores
    ``current``/``total`` integers only; count-only mode is
    rendered as a percentage asymptote toward 95, which produces
    the same visible behavior on the frontend progress bar as a
    live counter that never completes.
    """

    _MIN_INTERVAL_SECONDS = 0.5
    _UNKNOWN_TOTAL_CEILING = 95

    def __init__(self, loop, factory, scan_id) -> None:
        self._loop = loop
        self._factory = factory
        self._scan_id = scan_id
        self._stage = ""
        self._current = 0
        self._total = 0
        self._message = ""
        self._findings = 0
        self._last_write = 0.0
        self._last_stage = ""

    # ----------------------------------------------------------------
    # Display computation
    # ----------------------------------------------------------------
    def _display_pct(self) -> int:
        if self._total and self._total > 0:
            return min(100, int(self._current * 100 / self._total))
        return min(self._UNKNOWN_TOTAL_CEILING, max(0, self._current))

    # ----------------------------------------------------------------
    def _schedule(self, force: bool = False) -> None:
        now = time.monotonic()
        stage_changed = self._stage != self._last_stage
        if (
            not force
            and not stage_changed
            and (now - self._last_write) < self._MIN_INTERVAL_SECONDS
        ):
            return

        self._last_write = now
        self._last_stage = self._stage

        stage = self._stage or "Working"
        pct = self._display_pct()
        message = self._message
        findings = self._findings
        scan_id = self._scan_id
        factory = self._factory

        async def _write():
            try:
                async with factory() as db:
                    await set_progress(
                        db, scan_id, stage,
                        pct, 100, message, findings,
                    )
                    await db.commit()
            except Exception as e:
                logger.debug("Progress write failed: %s", e)

        try:
            asyncio.run_coroutine_threadsafe(_write(), self._loop)
        except Exception as e:
            logger.debug("Progress schedule failed: %s", e)

    # ----------------------------------------------------------------
    # ProgressReporter-compatible interface
    # ----------------------------------------------------------------
    @property
    def verbose(self) -> bool:
        return False

    def start(
        self,
        stage: str,
        total: Optional[int] = None,
        count_only: bool = False,
        detail: str = "",
    ) -> None:
        """Begin a new stage.

        Parameters mirror ``core.progress.ProgressReporter.start``:

        stage:
            Stage name shown on the progress bar.
        total:
            If set, ``current`` will be rendered as
            ``current/total`` percent. If None or 0, ``current`` is
            treated as a percentage that asymptotes to 95.
        count_only:
            Accepted for interface compatibility. The DB reporter
            has no separate rendering mode for a live count — the
            percentage asymptote is used instead.
        detail:
            Free-form trailing text seeded into the progress
            message. Cleared by the first ``update(detail=...)``
            that passes a non-empty value.
        """
        self._stage = stage or ""
        self._current = 0
        self._total = total if total else 0
        self._message = detail or ""
        # ``count_only`` intentionally unused. See the docstring.
        _ = count_only
        self._schedule(force=True)

    def update(
        self,
        current: Optional[int] = None,
        detail: str = "",
        advance: int = 0,
        total: Optional[int] = None,
    ) -> None:
        if current is not None:
            self._current = current
        elif advance:
            self._current += advance
        if total is not None:
            self._total = total
        if detail:
            self._message = detail
        self._schedule()

    def finish(self, message: str = "") -> None:
        self._current = self._total or 100
        if self._total == 0:
            self._current = 100
        if message:
            self._message = message
        self._schedule(force=True)

    def banner(self, message: str) -> None:
        self._message = message
        self._schedule(force=True)

    def stop(self) -> None:
        pass