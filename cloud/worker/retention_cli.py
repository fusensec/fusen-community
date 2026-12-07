"""Manual retention CLI.

Usage:
  python -m cloud.worker.retention_cli            # real run
  python -m cloud.worker.retention_cli --dry-run  # list only
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

from cloud.db.session import dispose_engine, get_session_factory, init_engine  # noqa: E402
from cloud.services.retention_service import run_retention  # noqa: E402

logger = logging.getLogger(__name__)


async def _main(dry_run: bool) -> int:
    init_engine()
    factory = get_session_factory()

    try:
        async with factory() as db:
            result = await run_retention(db, dry_run=dry_run)
    finally:
        await dispose_engine()

    print()
    print("=== Retention summary ===")
    print(f"  Trials checked:      {result.trials_checked}")
    print(f"  Trials deleted:      {result.trials_deleted}")
    print(f"  Trials skipped:      {result.trials_skipped_s3}")
    print(f"  Scans deleted:       {result.scans_deleted}")
    print(f"  S3 uploads deleted:  {result.s3_uploads_deleted}")
    print(f"  S3 reports deleted:  {result.s3_reports_deleted}")
    if result.errors:
        print(f"  Errors:              {len(result.errors)}")
        for e in result.errors[:10]:
            print(f"    - {e}")
    print()
    return 0


def cli() -> int:
    parser = argparse.ArgumentParser(
        prog="retention_cli",
        description="Run the data retention pass manually.",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="List eligible trials without deleting anything.",
    )
    args = parser.parse_args()
    return asyncio.run(_main(args.dry_run))


if __name__ == "__main__":
    sys.exit(cli())
