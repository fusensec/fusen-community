"""add split json keys

Revision ID: f7a8b9c0d1e2
Revises: f6a7b8c9d0e1
Create Date: 2026-10-08 14:00:00.000000

Extends the split-report feature to JSON. A combined scan previously
uploaded only one JSON (the DAST one, chosen by sort order), so the
SAST JSON was silently discarded the same way the SAST PDF was.

Uses IF NOT EXISTS so it is safe to apply to a database that already
has the columns from a manual fix.
"""
from typing import Sequence, Union

from alembic import op


revision: str = "f7a8b9c0d1e2"
down_revision: Union[str, None] = "f6a7b8c9d0e1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE scans "
        "ADD COLUMN IF NOT EXISTS report_sast_json_key VARCHAR(512)"
    )
    op.execute(
        "ALTER TABLE scans "
        "ADD COLUMN IF NOT EXISTS report_dast_json_key VARCHAR(512)"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE scans DROP COLUMN IF EXISTS report_dast_json_key"
    )
    op.execute(
        "ALTER TABLE scans DROP COLUMN IF EXISTS report_sast_json_key"
    )