"""Bridge between injection and polling."""
from __future__ import annotations

import logging
import time
import uuid
from typing import Any, Dict, List, Optional

from core.models import Finding

from .client import OOBClient
from .store import OOBStore

logger = logging.getLogger(__name__)


class OOBCorrelator:
    """Correlation surface for the DAST scanner."""

    def __init__(
        self,
        client: OOBClient,
        store: OOBStore,
        poll_interval_seconds: int = 60,
        poll_timeout_seconds: int = 1800,
    ) -> None:
        self.client = client
        self.store = store
        self.poll_interval_seconds = max(10, int(poll_interval_seconds))
        self.poll_timeout_seconds = max(60, int(poll_timeout_seconds))

        # Populated by poll_and_resolve() for the caller's log line.
        # ``last_weak_count`` counts correlations that produced only a
        # DNS lookup — resolved, but not exploitable evidence.
        self.last_weak_count = 0

        # Purge stale rows from prior runs at construction. Without
        # this, orphan rows accumulate forever in the SQLite store.
        try:
            purged = self.store.purge_stale(max_age_hours=24)
            if purged:
                logger.info(
                    "OOB: purged %d stale pending correlation(s) "
                    "at startup",
                    purged,
                )
        except Exception as e:
            logger.debug("OOB: purge_stale failed: %s", e)

    def register_injection(
        self,
        finding: Finding,
        scan_id: str,
        vuln_class: str,
        correlation_id: Optional[str] = None,
    ) -> str:
        """Register an OOB injection. Returns the correlation ID.

        ``correlation_id`` may be supplied by callers that had to embed the
        ID in a payload *before* the finding existed (password-reset
        poisoning, for example). Without it the correlator generated a
        fresh ID here, which could not match the callback from the payload
        that was actually sent.
        """
        if not finding.finding_id:
            finding.finding_id = str(uuid.uuid4())

        correlation_id = correlation_id or self.client.generate_correlation_id()
        finding.oob_correlation_id = correlation_id
        finding.oob_poll_status = "pending"

        self.store.record(
            correlation_id=correlation_id,
            scan_id=scan_id,
            finding_id=finding.finding_id,
            vuln_class=vuln_class,
            evidence_summary=(finding.description or "")[:500],
        )
        return correlation_id

    def poll_and_resolve(
        self,
        findings: List[Finding],
        scan_id: str,
        timeout_override: Optional[int] = None,
    ) -> int:
        """Poll the collaborator and enrich matching findings.

        ``timeout_override`` lets the caller cap the poll budget for
        bulk-fuzzing phases where a callback is unrealistic. The
        DAST scanner uses this when pending count is high (mostly
        brute-force probes) so a CLI scan does not spend 30 minutes
        waiting for a signal that will never arrive.

        Each iteration sends the current pending cids to the server
        as a ``cids=`` query parameter. Without this, a server that
        does not track per-token sessions cannot know which hits
        belong to this scanner, and returns 0 every time.
        """
        if not findings:
            return 0

        self.last_weak_count = 0

        pending = self.store.pending(scan_id)
        if not pending:
            # Nothing was ever registered for this scan. We must NOT
            # call finalize_pending() here: the findings were not
            # polled, and marking them "no_callback" would put a false
            # statement in the report. Their status stays "pending",
            # which the report renders as "not polled".
            logger.info(
                "OOB: no pending correlations for scan %s — "
                "nothing to poll", scan_id,
            )
            return 0

        effective_timeout = (
            int(timeout_override)
            if timeout_override is not None
            else self.poll_timeout_seconds
        )
        effective_timeout = max(30, effective_timeout)

        logger.info(
            "OOB: %d pending correlation(s) for scan %s; "
            "polling every %ds for up to %ds",
            len(pending), scan_id,
            self.poll_interval_seconds, effective_timeout,
        )

        resolved_count = 0
        deadline = time.monotonic() + effective_timeout
        first_pass = True

        while True:
            pending = self.store.pending(scan_id)
            if not pending:
                logger.info(
                    "OOB: all correlations resolved for scan %s",
                    scan_id,
                )
                break

            pending_cids = [p["correlation_id"] for p in pending]
            interactions = self.client.poll(cids=pending_cids)

            if interactions:
                resolved_count += self._resolve_batch(
                    interactions, findings, scan_id,
                )

            if not self.store.pending(scan_id):
                break

            if time.monotonic() >= deadline:
                logger.info(
                    "OOB: timeout reached with %d correlation(s) "
                    "still pending for scan %s",
                    len(self.store.pending(scan_id)), scan_id,
                )
                break

            if first_pass:
                sleep_seconds = 5
                first_pass = False
            else:
                sleep_seconds = self.poll_interval_seconds

            remaining = deadline - time.monotonic()
            sleep_seconds = max(1, min(sleep_seconds, int(remaining)))
            time.sleep(sleep_seconds)

        if self.last_weak_count:
            logger.info(
                "OOB: %d correlation(s) produced a DNS lookup only — "
                "not treated as exploitation evidence",
                self.last_weak_count,
            )

        self.finalize_pending(findings)

        # Clear rows for this scan now that every finding is either
        # confirmed or marked no_callback.
        try:
            purged = self.store.purge_scan(scan_id)
            if purged:
                logger.debug(
                    "OOB: purged %d finalized correlation(s) "
                    "for scan %s",
                    purged, scan_id,
                )
        except Exception as e:
            logger.debug("OOB: purge_scan failed: %s", e)

        return resolved_count

    # Protocols that prove the target actually fetched the payload.
    # The OOB server records "http" for HTTP(S) hits and "dns" for
    # resolver lookups. A DNS lookup alone is NOT proof of execution:
    # corporate resolvers and middleboxes routinely prefetch every
    # hostname they see in headers/URLs (observed in production: 57/57
    # blind probes "confirmed" by DNS from two recurring resolver IPs).
    _STRONG_PROTOCOLS = ("http", "https")

    def _resolve_batch(
        self,
        interactions: List[Any],
        findings: List[Finding],
        scan_id: str,
    ) -> int:
        """Match interactions to findings. Returns confirmed count.

        Correlations that produced only DNS lookups are resolved with
        status ``dns_only`` and counted in ``last_weak_count``; they are
        not confirmations.
        """
        by_finding_id: Dict[str, Finding] = {
            f.finding_id: f for f in findings if f.finding_id
        }

        # Group first: a correlation can produce both a DNS lookup and
        # an HTTP hit, and the HTTP hit must win.
        grouped: Dict[str, List[Any]] = {}
        for interaction in interactions:
            cid = str(getattr(interaction, "unique_id", "") or "")
            if cid:
                grouped.setdefault(cid, []).append(interaction)

        confirmed = 0
        for unique_id, hits in grouped.items():
            entry = self.store.resolve(unique_id)
            if entry is None:
                continue
            if entry["scan_id"] != scan_id:
                continue
            if entry["confirmed_at"] is not None:
                continue

            finding = by_finding_id.get(entry["finding_id"])
            if finding is None:
                continue

            strong = [
                h for h in hits
                if str(getattr(h, "protocol", "") or "").lower()
                in self._STRONG_PROTOCOLS
            ]

            if strong:
                self._apply_confirmation(finding, strong[0])
                confirmed += 1
                best = strong[0]
            else:
                self._apply_dns_only(finding, hits[0])
                self.last_weak_count += 1
                best = hits[0]

            # Resolved either way: keeping the row pending would make the
            # poll loop run to its full timeout for a correlation that
            # already produced all the evidence it is going to produce.
            self.store.mark_confirmed(
                unique_id,
                {
                    "protocol": best.protocol,
                    "remote_address": best.remote_address,
                    "timestamp": best.timestamp,
                    "raw": (best.raw or "")[:500],
                },
            )

        return confirmed

    @staticmethod
    def _interaction_record(interaction: Any) -> Dict[str, str]:
        return {
            "unique_id": str(getattr(interaction, "unique_id", "") or ""),
            "protocol": str(getattr(interaction, "protocol", "") or ""),
            "remote_address": str(
                getattr(interaction, "remote_address", "") or "",
            ),
            "timestamp": str(getattr(interaction, "timestamp", "") or ""),
            "raw": str(getattr(interaction, "raw", "") or "")[:500],
        }

    def _apply_confirmation(self, finding: Finding, interaction: Any) -> None:
        finding.oob_poll_status = "confirmed"
        finding.oob_interactions.append(
            self._interaction_record(interaction)
        )
        finding.verdict = "TRUE_POSITIVE"
        finding.confidence = "HIGH"
        finding.confidence_score = 95
        finding.evidence_type = "oob"

        finding.description = (
            f"Blind {finding.category} confirmed via out-of-band callback. "
            f"The target executed the injected payload and made a "
            f"{interaction.protocol.upper()} request from "
            f"{interaction.remote_address}."
        )

        note = (
            f"Confirmed via out-of-band callback: "
            f"{interaction.protocol.upper() or 'request'} from "
            f"{interaction.remote_address or 'unknown'} at "
            f"{interaction.timestamp or 'unknown time'}"
        )
        finding.reasoning = (
            (finding.reasoning + "\n\n" + note)
            if finding.reasoning else note
        )
        logger.info(
            "OOB: confirmed %s via %s from %s",
            finding.rule_id,
            interaction.protocol or "callback",
            interaction.remote_address or "unknown",
        )

    def _apply_dns_only(self, finding: Finding, interaction: Any) -> None:
        """Record a DNS-only lookup without claiming exploitation."""
        finding.oob_poll_status = "dns_only"
        finding.oob_interactions.append(
            self._interaction_record(interaction)
        )
        # Keep the declared severity; this is an unresolved observation.
        finding.verdict = "UNCERTAIN"
        finding.confidence = "MEDIUM"
        finding.confidence_score = 50
        finding.evidence_type = "oob"

        note = (
            f"Out-of-band DNS lookup observed from "
            f"{interaction.remote_address or 'unknown'} at "
            f"{interaction.timestamp or 'unknown time'}, but the target "
            f"never fetched the payload over HTTP. A resolver or "
            f"middlebox may have prefetched the hostname; this is not "
            f"evidence that the target executed the payload."
        )
        finding.reasoning = (
            (finding.reasoning + "\n\n" + note)
            if finding.reasoning else note
        )
        logger.info(
            "OOB: DNS-only lookup for %s from %s — not confirmed",
            finding.rule_id,
            interaction.remote_address or "unknown",
        )

    def finalize_pending(self, findings: List[Finding]) -> None:
        """Mark any still-pending findings as ``no_callback``."""
        for f in findings:
            if f.oob_poll_status == "pending":
                f.oob_poll_status = "no_callback"