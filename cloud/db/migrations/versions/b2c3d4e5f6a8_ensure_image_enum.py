"""Ensure the uppercase IMAGE enum label exists.

SAEnum stores Python enum names, so inserting ScanType.IMAGE requires
the label 'IMAGE' in the Postgres enum. Older migrations only added
lowercase 'image', which made image scans fail with an invalid enum
value error.

Revision ID: b2c3d4e5f6a8
Revises: a1b2c3d4e5f7
"""
from __future__ import annotations

from alembic import op

revision = "b2c3d4e5f6a8"
down_revision = "a1b2c3d4e5f7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TYPE scan_type ADD VALUE IF NOT EXISTS 'IMAGE'")
    op.execute("ALTER TYPE scan_type ADD VALUE IF NOT EXISTS 'image'")


def downgrade() -> None:
    # PostgreSQL cannot safely remove an enum label.
    pass
