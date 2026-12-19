"""remove trial and quota schema

Revision ID: d7e8f9a0b1c2
Revises: c1d2e3f4a5b6
Create Date: 2026-12-11 00:00:00.000000

Community has no trials or quotas. Drop the trial tables, the
per-scan trial foreign key and the global trial config table.
All steps are idempotent so this is safe on partially migrated DBs.
"""
from typing import Sequence, Union

from alembic import op


revision: str = "d7e8f9a0b1c2"
down_revision: Union[str, None] = "c1d2e3f4a5b6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("DROP TABLE IF EXISTS trial_surveys")
    op.execute("DROP INDEX IF EXISTS ix_scans_trial_id")
    op.execute(
        "ALTER TABLE scans DROP COLUMN IF EXISTS trial_id"
    )
    op.execute("DROP TABLE IF EXISTS trials")
    op.execute("DROP TABLE IF EXISTS global_trial_config")
    op.execute("DROP TYPE IF EXISTS trial_status")


def downgrade() -> None:
    # The trial/quota system is intentionally not restored in Community.
    pass
