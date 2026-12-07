"""Bulk DAST runner.

Reads a file of target URLs (one per line, '#' comments skipped),
runs the DAST scanner against each, and records completion so the
scan can resume after interruption.

Unauthenticated by design.

Resume protocol
---------------
Before running a target, check whether its URL appears in the
resume file. If yes, skip. After a successful scan, append the URL
to the resume file. Failures are written to a separate fail file
with the error message.

Failure handling
----------------
The fail file is append-only: every failure writes a line
``url\\terror``. On resume, the runner counts how many times each
URL has failed. Two flags control retry behaviour:

  ``--skip-failed``       Never retry a target that has failed
                          at least once (equivalent to
                          ``--max-attempts 1``).
  ``--max-attempts N``    Retry a failed target at most N times
                          total, then skip. ``0`` (default) means
                          unlimited retries, preserving the
                          historical behaviour.

Both flags are opt-in. Without them, a persistently broken
target is re-attempted on every run — a real problem for
targets with dead DNS, expired TLS certs, or permanent WAF
blocks.

Clearing failures
-----------------
To retry every previously failed target once (for a post-fix
re-check), either:

    rm targets.txt.failed

or move the fail file aside:

    mv targets.txt.failed targets.txt.failed.$(date +%F)

Either approach makes ``failed_counts`` empty on the next run,
so nothing is skipped.

Tech stack
----------
Every per-target result now carries the detected tech stack
summary in the ``tech_stack`` field. At the end of the run, a
per-language tally is logged. Useful for triaging a large fleet
where scan noise varies by stack.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse

from core.models import ScanSummary
from core.progress import ProgressReporter

from .scanner import DastScanner

logger = logging.getLogger(__name__)


@dataclass
class BulkSummary:
    total_targets: int = 0
    skipped: int = 0
    skipped_failed: int = 0
    succeeded: int = 0
    failed: int = 0
    duration_seconds: float = 0.0
    results: List[dict] = field(default_factory=list)
    threshold_hit: bool = False


class BulkDastRunner:
    """Runs DAST against a list of URLs with resume support."""

    def __init__(
        self,
        config,
        llm_client=None,
        progress: Optional[ProgressReporter] = None,
        report_formats: Optional[Set[str]] = None,
        fail_dast_on: Optional[str] = None,
        skip_failed: bool = False,
        max_attempts: int = 0,
    ) -> None:
        self.config = config
        self.llm = llm_client
        self.progress = progress or ProgressReporter()
        self.report_formats: Set[str] = (
            report_formats if report_formats else {"pdf"}
        )
        self.fail_dast_on = (
            fail_dast_on.strip().upper() if fail_dast_on else None
        )
        self.auth = None

        # Failure-retry policy. Both are opt-in so historical
        # behaviour (retry forever) is preserved when neither is
        # set. ``skip_failed=True`` is shorthand for max_attempts=1.
        self.skip_failed = bool(skip_failed)
        self.max_attempts = max(0, int(max_attempts))
        if self.skip_failed and self.max_attempts == 0:
            self.max_attempts = 1

    # ----------------------------------------------------------------
    async def run(
        self,
        targets_file: Path,
        resume_file: Optional[Path] = None,
        fail_file: Optional[Path] = None,
        skip_existing_reports: bool = False,
    ) -> BulkSummary:
        if getattr(self, "auth", None) is not None:
            raise ValueError(
                "Bulk DAST does not support authenticated scans. "
                "Run each target individually with --auth-config."
            )

        targets_file = Path(targets_file).resolve()
        if not targets_file.exists():
            raise FileNotFoundError(
                f"Targets file not found: {targets_file}"
            )

        if resume_file is None:
            resume_file = targets_file.with_suffix(
                targets_file.suffix + ".done"
            )
        else:
            resume_file = Path(resume_file).resolve()

        if fail_file is None:
            fail_file = targets_file.with_suffix(
                targets_file.suffix + ".failed"
            )
        else:
            fail_file = Path(fail_file).resolve()

        all_targets = self._read_targets(targets_file)
        done = self._read_done(resume_file)
        failed_counts = self._read_failed(fail_file)

        # Compute pending: exclude done URLs, and (optionally)
        # URLs whose failure count has hit the retry cap.
        pending: List[str] = []
        skipped_failed = 0
        for u in all_targets:
            if u in done:
                continue
            if (
                self.max_attempts > 0
                and failed_counts.get(u, 0) >= self.max_attempts
            ):
                skipped_failed += 1
                continue
            pending.append(u)

        bulk = BulkSummary(total_targets=len(all_targets))
        bulk.skipped_failed = skipped_failed

        logger.info(
            "Bulk DAST: %d targets total, %d already done, "
            "%d previously failed (skipped), %d pending",
            len(all_targets), len(done),
            skipped_failed, len(pending),
        )

        if not pending:
            logger.info("Nothing to do — all targets already done "
                        "or permanently failed.")
            bulk.skipped = len(all_targets)
            return bulk

        started = time.time()
        reports_dir = Path(self.config.report_output_dir)

        for idx, url in enumerate(pending, 1):
            self.progress.banner(
                f"[{idx}/{len(pending)}] {url}"
            )

            # Log the current attempt count so an operator can see
            # how many times this target has failed before.
            prior = failed_counts.get(url, 0)
            if prior > 0:
                logger.info(
                    "  Retrying — %d prior failure(s) recorded",
                    prior,
                )

            if skip_existing_reports and self._has_report(
                reports_dir, url,
            ):
                logger.info("  Skipping - report already exists")
                bulk.skipped += 1
                self._append_line(resume_file, url)
                continue

            try:
                summary = await self._scan_one(url)
                bulk.succeeded += 1
                bulk.results.append({
                    "url": url,
                    "status": "ok",
                    "findings": summary.total_findings,
                    "duration": summary.duration_seconds,
                    "tech_stack": getattr(
                        summary, "tech_stack_summary", "",
                    ) or "",
                })
                if getattr(summary, "threshold_hit", False):
                    bulk.threshold_hit = True
                    logger.info(
                        "  Threshold hit (%s)",
                        self.fail_dast_on,
                    )
                self._append_line(resume_file, url)
                logger.info(
                    "  Done: %d findings in %.1fs",
                    summary.total_findings, summary.duration_seconds,
                )
            except Exception as e:
                bulk.failed += 1
                bulk.results.append({
                    "url": url,
                    "status": "failed",
                    "error": str(e),
                })
                self._append_line(
                    fail_file, f"{url}\t{type(e).__name__}: {e}",
                )
                logger.error("  Failed: %s", e)
                continue

        bulk.duration_seconds = time.time() - started
        self._print_bulk_summary(bulk)
        return bulk

    # ----------------------------------------------------------------
    async def _scan_one(self, url: str) -> ScanSummary:
        scanner = DastScanner(
            config=self.config,
            llm_client=self.llm,
            fail_dast_on=self.fail_dast_on,
            auth=None,
            progress=self.progress,
        )
        return await scanner.scan(
            target_url=url,
            scan_type="all",
            output_pdf=None,
            write_html="html" in self.report_formats,
            write_json="json" in self.report_formats,
            write_pdf="pdf" in self.report_formats,
        )

    # ----------------------------------------------------------------
    @staticmethod
    def _read_targets(path: Path) -> List[str]:
        out: List[str] = []
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if not line.startswith(("http://", "https://")):
                line = "https://" + line
            out.append(line)
        return out

    @staticmethod
    def _read_done(path: Path) -> set:
        if not path.exists():
            return set()
        out = set()
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line:
                out.add(line)
        return out

    @staticmethod
    def _read_failed(path: Path) -> Dict[str, int]:
        """Return ``{url: failure_count}`` from the fail file.

        Each line is ``url\\terror`` (the error message may contain
        tabs; only the first tab matters). Multiple lines for the
        same URL represent multiple failed attempts.

        Returns an empty dict when the file is missing or empty.
        Malformed lines (no URL) are silently skipped — a stale or
        half-written fail file should not abort the whole run.
        """
        if not path.exists():
            return {}
        counts: Dict[str, int] = {}
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as e:
            logger.warning(
                "Could not read fail file %s: %s", path, e,
            )
            return {}
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            url = line.split("\t", 1)[0].strip()
            if not url:
                continue
            counts[url] = counts.get(url, 0) + 1
        return counts

    @staticmethod
    def _append_line(path: Path, line: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()

    def _has_report(self, reports_dir: Path, url: str) -> bool:
        host = urlparse(url).hostname or ""
        if not host:
            return False
        safe_host = host.replace(".", "_").replace(":", "_")
        if not reports_dir.exists():
            return False

        patterns: List[str] = []
        if "pdf" in self.report_formats:
            patterns.append(f"dast_report_{safe_host}_*.pdf")
        if "html" in self.report_formats:
            patterns.append(f"dast_report_{safe_host}_*.html")
        if "json" in self.report_formats:
            patterns.append(f"dast_report_{safe_host}_*.json")

        if not patterns:
            patterns = [
                f"dast_report_{safe_host}_*.pdf",
                f"dast_report_{safe_host}_*.html",
                f"dast_report_{safe_host}_*.json",
            ]

        for pat in patterns:
            try:
                if any(reports_dir.glob(pat)):
                    return True
            except Exception:
                continue
        return False

    # ----------------------------------------------------------------
    def _print_bulk_summary(self, bulk: BulkSummary) -> None:
        logger.info("")
        logger.info("=" * 60)
        logger.info("Bulk DAST complete")
        logger.info("  Total targets:  %d", bulk.total_targets)
        logger.info("  Succeeded:      %d", bulk.succeeded)
        logger.info("  Failed:         %d", bulk.failed)
        logger.info("  Skipped:        %d", bulk.skipped)
        if bulk.skipped_failed:
            logger.info(
                "  Skipped-failed: %d", bulk.skipped_failed,
            )
        logger.info("  Formats:        %s",
                    ", ".join(sorted(self.report_formats)))
        logger.info("  Threshold hit:  %s",
                    "yes" if bulk.threshold_hit else "no")
        logger.info("  Duration:       %.1fs", bulk.duration_seconds)

        stack_counts: dict[str, int] = {}
        for r in bulk.results:
            if r.get("status") != "ok":
                continue
            stack = r.get("tech_stack", "") or "unknown"
            lang = "unknown"
            if "langs=" in stack:
                try:
                    lang = stack.split("langs=")[1].split()[0]
                except Exception:
                    pass
            stack_counts[lang] = stack_counts.get(lang, 0) + 1
        if stack_counts:
            top = sorted(
                stack_counts.items(), key=lambda kv: -kv[1],
            )[:6]
            logger.info(
                "  Stacks:         %s",
                ", ".join(f"{k}={v}" for k, v in top),
            )
        logger.info("=" * 60)