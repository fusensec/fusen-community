"""Data retention (Community edition).

Community has no subscription expiry, so there is nothing to delete here.
The scheduler still calls :func:`run_retention` for API/CLI compatibility
and returns an empty report.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy.ext.asyncio import AsyncSession


@dataclass
class RetentionResult:
    scans_checked: int = 0
    scans_deleted: int = 0
    errors: list[str] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"checked={self.scans_checked} "
            f"deleted={self.scans_deleted} "
            f"errors={len(self.errors)}"
        )


async def find_eligible_scans(db: AsyncSession) -> list:
    """Community keeps scan data; no scans are eligible for deletion."""
    return []


async def run_retention(
    db: AsyncSession,
    *,
    dry_run: bool = False,
) -> RetentionResult:
    return RetentionResult()
