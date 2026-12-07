"""Upload generated reports to the reports bucket."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from cloud.services import storage_service
from cloud.settings import get_settings

logger = logging.getLogger(__name__)


def upload_report(
    local_path: Optional[Path],
    key: str,
) -> Optional[str]:
    """Upload a local report file to scanner-reports. Returns key."""
    if local_path is None or not local_path.exists():
        return None
    settings = get_settings()
    try:
        with open(local_path, "rb") as fh:
            storage_service.upload_fileobj(
                fh, key,
                bucket=settings.s3_bucket_reports,
                content_type=_content_type_for(local_path.suffix),
            )
        return key
    except Exception as e:
        logger.error("Report upload failed for %s: %s", local_path, e)
        return None


def _content_type_for(suffix: str) -> str:
    return {
        ".pdf": "application/pdf",
        ".html": "text/html; charset=utf-8",
        ".json": "application/json",
        ".sarif": "application/json",
    }.get(suffix.lower(), "application/octet-stream")