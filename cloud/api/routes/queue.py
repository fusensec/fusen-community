"""Queue status endpoint."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import current_user, db_session
from cloud.db.enums import ScanStatus
from cloud.db.models.scan import Scan
from cloud.db.models.user import User
from cloud.schemas.scan import QueueStatusOut
from cloud.services import queue_service
from cloud.services.trial_service import get_or_create_global_config

router = APIRouter(prefix="/queue", tags=["queue"])


@router.get("/status", response_model=QueueStatusOut)
async def status(
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> QueueStatusOut:
    length = queue_service.queue_length()
    running = queue_service.running_job()

    cfg = await get_or_create_global_config(db)
    worker_count = queue_service.worker_count()

    my_position = None
    eta = None
    row = (
        await db.execute(
            select(Scan)
            .where(
                Scan.user_id == user.id,
                Scan.status == ScanStatus.QUEUED,
            )
            .order_by(Scan.created_at)
            .limit(1)
        )
    ).scalar_one_or_none()
    if row is not None:
        my_position = queue_service.queue_position(str(row.id))
        if my_position is not None:
            eta = queue_service.eta_seconds(
                row.type.value, my_position,
            )

    return QueueStatusOut(
        queue_length=length,
        running=running,
        eta_seconds=eta,
        your_position=my_position,
        worker_concurrency=int(cfg.worker_concurrency),
        workers_alive=worker_count,
    )
