"""Audit log writer."""
from __future__ import annotations

import logging
from typing import Optional
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from cloud.db.models.audit_log import AuditLog

logger = logging.getLogger(__name__)


async def log_action(
    db: AsyncSession,
    *,
    actor_user_id: Optional[UUID],
    actor_ip: str = "",
    action: str,
    target_type: str = "",
    target_id: str = "",
    details: Optional[dict] = None,
) -> None:
    entry = AuditLog(
        actor_user_id=actor_user_id,
        actor_ip=actor_ip or "",
        action=action,
        target_type=target_type or "",
        target_id=str(target_id or ""),
        details=details or {},
    )
    db.add(entry)
    try:
        await db.flush()
    except Exception as e:
        logger.error("Audit write failed: %s", e)
