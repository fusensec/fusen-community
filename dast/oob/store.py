"""Correlation-ID persistence.

The store maps a correlation ID (from a payload) to the finding
that generated it. The mapping survives the gap between injection
and callback, which can be minutes or hours. Two backends:

  * ``SqliteOOBStore``  — file-backed, used by CLI runs.
  * ``MemoryOOBStore``  — in-process dict, used by cloud workers.

Both backends implement the same interface, so the correlator
does not care which one is active.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class OOBStore(ABC):
    """Abstract persistence interface."""

    @abstractmethod
    def record(
        self,
        correlation_id: str,
        scan_id: str,
        finding_id: str,
        vuln_class: str,
        evidence_summary: str,
    ) -> None:
        """Store the mapping from correlation ID to finding."""

    @abstractmethod
    def resolve(self, correlation_id: str) -> Optional[Dict[str, Any]]:
        """Return the stored finding context, or None."""

    @abstractmethod
    def mark_confirmed(
        self, correlation_id: str, interaction: Dict[str, Any],
    ) -> None:
        """Record that an interaction was received."""

    @abstractmethod
    def pending(self, scan_id: str) -> List[Dict[str, Any]]:
        """Return all unresolved entries for a scan."""

    def purge_stale(self, max_age_hours: int = 24) -> int:
        """Delete unconfirmed rows older than ``max_age_hours``.

        Prevents the SQLite store from growing unbounded across
        CLI runs. Rows are considered "stale" when they were
        recorded more than ``max_age_hours`` ago and never received
        a callback. 24 hours is well past any realistic OOB
        callback latency (DNS TTL + target queue + collaborator
        poll interval is bounded by minutes, not hours).

        Returns the number of rows deleted. Safe to call on any
        backend; the default implementation returns 0.
        """
        return 0

    def purge_scan(self, scan_id: str) -> int:
        """Delete all unconfirmed rows belonging to one scan.

        Called by the correlator after ``finalize_pending`` so a
        subsequent scan with the same scan_id (e.g. repeated CLI
        runs, both using "unknown") does not re-poll correlations
        that can never resolve.

        Returns the number of rows deleted. Safe to call on any
        backend; the default implementation returns 0.
        """
        return 0

    def close(self) -> None:
        """Release any held resources. No-op for the memory store."""


class SqliteOOBStore(OOBStore):
    """File-backed persistence for CLI mode."""

    def __init__(self, path: str) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        self._path = p
        self._lock = threading.RLock()
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS oob_correlations (
                    correlation_id  TEXT PRIMARY KEY,
                    scan_id         TEXT NOT NULL,
                    finding_id      TEXT NOT NULL,
                    vuln_class      TEXT NOT NULL,
                    evidence_summary TEXT NOT NULL DEFAULT '',
                    created_at      TEXT NOT NULL,
                    confirmed_at    TEXT,
                    interaction     TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_oob_scan_id "
                "ON oob_correlations(scan_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS ix_oob_confirmed "
                "ON oob_correlations(confirmed_at)"
            )

    def record(
        self,
        correlation_id: str,
        scan_id: str,
        finding_id: str,
        vuln_class: str,
        evidence_summary: str,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO oob_correlations (
                    correlation_id, scan_id, finding_id,
                    vuln_class, evidence_summary,
                    created_at, confirmed_at, interaction
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (
                    correlation_id, scan_id, finding_id,
                    vuln_class, evidence_summary[:500],
                    now,
                ),
            )

    def resolve(
        self, correlation_id: str,
    ) -> Optional[Dict[str, Any]]:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM oob_correlations "
                "WHERE correlation_id = ?",
                (correlation_id,),
            ).fetchone()
        if row is None:
            return None
        return dict(row)

    def mark_confirmed(
        self,
        correlation_id: str,
        interaction: Dict[str, Any],
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._conn() as conn:
            conn.execute(
                "UPDATE oob_correlations "
                "SET confirmed_at = ?, interaction = ? "
                "WHERE correlation_id = ? AND confirmed_at IS NULL",
                (
                    now,
                    json.dumps(interaction, ensure_ascii=False),
                    correlation_id,
                ),
            )

    def pending(self, scan_id: str) -> List[Dict[str, Any]]:
        with self._lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM oob_correlations "
                "WHERE scan_id = ? AND confirmed_at IS NULL",
                (scan_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # FIX: two purge helpers to prevent unbounded growth
    # ------------------------------------------------------------------
    def purge_stale(self, max_age_hours: int = 24) -> int:
        cutoff = (
            datetime.now(timezone.utc)
            - timedelta(hours=max_age_hours)
        ).isoformat()
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "DELETE FROM oob_correlations "
                "WHERE confirmed_at IS NULL AND created_at < ?",
                (cutoff,),
            )
            return cur.rowcount

    def purge_scan(self, scan_id: str) -> int:
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "DELETE FROM oob_correlations "
                "WHERE scan_id = ? AND confirmed_at IS NULL",
                (scan_id,),
            )
            return cur.rowcount


class MemoryOOBStore(OOBStore):
    """In-process persistence for cloud mode."""

    def __init__(self) -> None:
        self._data: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.RLock()

    def record(
        self,
        correlation_id: str,
        scan_id: str,
        finding_id: str,
        vuln_class: str,
        evidence_summary: str,
    ) -> None:
        with self._lock:
            self._data[correlation_id] = {
                "correlation_id": correlation_id,
                "scan_id": scan_id,
                "finding_id": finding_id,
                "vuln_class": vuln_class,
                "evidence_summary": evidence_summary[:500],
                "created_at": datetime.now(
                    timezone.utc,
                ).isoformat(),
                "confirmed_at": None,
                "interaction": None,
            }

    def resolve(
        self, correlation_id: str,
    ) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._data.get(correlation_id)
            return dict(entry) if entry else None

    def mark_confirmed(
        self,
        correlation_id: str,
        interaction: Dict[str, Any],
    ) -> None:
        with self._lock:
            entry = self._data.get(correlation_id)
            if entry is None:
                return
            if entry["confirmed_at"] is not None:
                return
            entry["confirmed_at"] = datetime.now(
                timezone.utc,
            ).isoformat()
            entry["interaction"] = interaction

    def pending(self, scan_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                dict(e) for e in self._data.values()
                if e["scan_id"] == scan_id
                and e["confirmed_at"] is None
            ]

    # ------------------------------------------------------------------
    # FIX: two purge helpers (no-ops would also work here, but
    # the memory store can actually free the dict entries).
    # ------------------------------------------------------------------
    def purge_stale(self, max_age_hours: int = 24) -> int:
        cutoff = (
            datetime.now(timezone.utc)
            - timedelta(hours=max_age_hours)
        ).isoformat()
        with self._lock:
            before = len(self._data)
            self._data = {
                k: v for k, v in self._data.items()
                if not (
                    v["confirmed_at"] is None
                    and v["created_at"] < cutoff
                )
            }
            return before - len(self._data)

    def purge_scan(self, scan_id: str) -> int:
        with self._lock:
            before = len(self._data)
            self._data = {
                k: v for k, v in self._data.items()
                if not (
                    v["scan_id"] == scan_id
                    and v["confirmed_at"] is None
                )
            }
            return before - len(self._data)