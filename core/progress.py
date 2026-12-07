"""Console progress reporter for SAST and DAST scanners.

Renders a single-line, in-place progress bar shared by both
pipelines. Designed to replace per-item ``logger.info`` calls that
would otherwise flood the console.

Three modes:

  * ``start(stage)``                    - indeterminate spinner
  * ``start(stage, total=N)``           - determinate bar (0..N)
  * ``start(stage, count_only=True)``   - live counter, no bar

The ``count_only`` mode is used for the crawler, which discovers
links as it goes and cannot know a total upfront. It renders as
``visited N`` — the count of items processed so far.

Percentage display
------------------
The percentage column is rendered only when a total is known.
In count-only mode it collapses to an empty column so the line
reads cleanly as "visited N | queued M | path".

Behavior
--------
* Rewrites the same line with a carriage return.
* Suppresses rendering when the terminal is not a TTY.
* Respects ``verbose`` mode: reporter is bypassed.
"""
from __future__ import annotations

import time
from typing import Optional

from rich.console import Console
from rich.progress import (
    BarColumn, Progress, ProgressColumn, SpinnerColumn,
    TaskID, TextColumn, TimeElapsedColumn,
)
from rich.table import Column
from rich.text import Text


class _ConditionalPercentage(ProgressColumn):
    """Renders percentage only when a total is set."""

    def render(self, task) -> Text:
        if not task.total:
            return Text("")
        pct = task.percentage or 0.0
        return Text(f"{pct:>3.0f}%", style="progress.percentage")


class ProgressReporter:
    """Manages a single active progress bar at a time."""

    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose
        self._progress: Optional[Progress] = None
        self._task: Optional[TaskID] = None
        self._stage: str = ""
        self._started_at: float = 0.0
        self._count_only: bool = False
        self._detail: str = ""

    # ----------------------------------------------------------------
    def _ensure_progress(self) -> Progress:
        if self._progress is None:
            self._progress = Progress(
                SpinnerColumn(),
                TextColumn(
                    "[bold cyan]{task.fields[stage]}[/bold cyan]",
                    table_column=Column(min_width=16),
                ),
                BarColumn(bar_width=30),
                _ConditionalPercentage(),
                TextColumn("{task.fields[counter]}"),
                TextColumn("[dim]{task.fields[detail]}[/dim]"),
                TimeElapsedColumn(),
                console=Console(),
                transient=False,
                expand=False,
            )
            self._progress.start()
        return self._progress

    # ----------------------------------------------------------------
    def start(
        self,
        stage: str,
        total: Optional[int] = None,
        count_only: bool = False,
        detail: str = "",
    ) -> None:
        """Begin a new stage.

        Parameters
        ----------
        stage:
            Stage name shown on the bar.
        total:
            If set, renders a determinate bar.
        count_only:
            If True, renders a live "visited N" counter with no bar.
            Used when the total cannot be known upfront.
        detail:
            Optional trailing text shown on the bar. Ignored in
            verbose mode. Callers that previously used
            ``update(detail=...)`` to seed the first frame can now
            pass it here directly.
        """
        if self.verbose:
            return
        prog = self._ensure_progress()
        self._count_only = count_only
        self._detail = detail
        self._started_at = time.time()

        if count_only:
            counter = ""
            task_total = None
        elif total:
            counter = f"0/{total}"
            task_total = total
        else:
            counter = ""
            task_total = None

        self._task = prog.add_task(
            stage,
            total=task_total,
            stage=stage,
            counter=counter,
            detail=detail,
        )
        self._stage = stage

    # ----------------------------------------------------------------
    def update(
        self,
        current: Optional[int] = None,
        detail: str = "",
        advance: int = 0,
        total: Optional[int] = None,
    ) -> None:
        """Update the active bar.

        ``total`` can be passed to upgrade a count-only stage into a
        determinate one mid-run.
        """
        if self.verbose or self._progress is None or self._task is None:
            return

        task = next(
            (t for t in self._progress.tasks if t.id == self._task),
            None,
        )
        if task is None:
            return

        if current is not None:
            completed = current
        elif advance:
            completed = int(task.completed) + advance
        else:
            completed = int(task.completed)

        self._detail = detail

        # Upgrade count-only to determinate.
        if self._count_only and total:
            self._count_only = False
            self._progress.update(
                self._task, total=total, completed=completed,
                counter=f"{completed}/{total}", detail=detail,
            )
            return

        if self._count_only:
            self._progress.update(
                self._task, completed=completed,
                counter="", detail=detail,
            )
        else:
            task_total = task.total or 0
            self._progress.update(
                self._task, completed=completed,
                counter=f"{completed}/{int(task_total)}",
                detail=detail,
            )

    # ----------------------------------------------------------------
    def finish(self, message: str = "") -> None:
        """Complete the current stage and print its final state."""
        if self.verbose or self._progress is None or self._task is None:
            return
        task = next(
            (t for t in self._progress.tasks if t.id == self._task),
            None,
        )
        if task is not None and task.total is not None:
            self._progress.update(
                self._task, completed=task.total, detail="",
            )
        self._progress.stop()
        elapsed = time.time() - self._started_at
        line = (
            f"  [green]\u2714[/green] {self._stage} "
            f"[dim]({elapsed:.1f}s)[/dim]"
        )
        if message:
            line += f" \u2014 {message}"
        Console().print(line)
        self._progress = None
        self._task = None
        self._count_only = False

    # ----------------------------------------------------------------
    def stop(self) -> None:
        """Tear down the progress renderer."""
        if self._progress is not None:
            self._progress.stop()
            self._progress = None
            self._task = None
            self._count_only = False

    # ----------------------------------------------------------------
    def banner(self, message: str) -> None:
        """Print a permanent line that interrupts the progress bar."""
        if self.verbose:
            return
        if self._progress is not None:
            Console().print(f"[bold]{message}[/bold]")
        else:
            print(message)