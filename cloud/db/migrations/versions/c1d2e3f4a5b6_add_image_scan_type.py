"""Add IMAGE to the scan_type enum.

Revision ID: c1d2e3f4a5b6
Revises: 9c4d7e2a1b6f
"""
from __future__ import annotations

from alembic import op

revision = "c1d2e3f4a5b6"
down_revision = "9c4d7e2a1b6f"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # SAEnum stores enum NAMES (uppercase), not the str values.
    op.execute("ALTER TYPE scan_type ADD VALUE IF NOT EXISTS 'IMAGE'")
    op.execute("ALTER TYPE scan_type ADD VALUE IF NOT EXISTS 'image'")


def downgrade() -> None:
    # PostgreSQL cannot remove an enum value safely; no-op.
    pass
