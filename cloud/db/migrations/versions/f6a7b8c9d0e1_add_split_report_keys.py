"""add split report keys

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-10-08 10:00:00.000000

Adds two columns that store the individual SAST and DAST reports
produced by a combined scan. Previously only one PDF was uploaded
(the DAST one, chosen by sort order in runner._find_report), so the
SAST report was silently discarded.

Uses IF NOT EXISTS so the migration is safe on a database that
already has the columns from a manual fix.
"""
from typing import Sequence, Union

from alembic import op


revision: str = "f6a7b8c9d0e1"
down_revision: Union[str, None] = "e5f6a7b8c9d0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE scans "
        "ADD COLUMN IF NOT EXISTS report_sast_pdf_key VARCHAR(512)"
    )
    op.execute(
        "ALTER TABLE scans "
        "ADD COLUMN IF NOT EXISTS report_dast_pdf_key VARCHAR(512)"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE scans DROP COLUMN IF EXISTS report_dast_pdf_key"
    )
    op.execute(
        "ALTER TABLE scans DROP COLUMN IF EXISTS report_sast_pdf_key"
    )