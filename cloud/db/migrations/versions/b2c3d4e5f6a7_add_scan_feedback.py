"""add scan feedback

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-10-05 20:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "b2c3d4e5f6a7"
down_revision: Union[str, None] = "a1b2c3d4e5f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scan_feedback",
        sa.Column(
            "id", sa.BigInteger(), autoincrement=True, nullable=False,
        ),
        sa.Column("scan_id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("rating", sa.Integer(), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"], ["scans.id"],
            name=op.f("fk_scan_feedback_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"],
            name=op.f("fk_scan_feedback_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_feedback")),
        sa.UniqueConstraint(
            "scan_id", name=op.f("uq_scan_feedback_scan_id"),
        ),
        sa.CheckConstraint(
            "rating >= 1 AND rating <= 5",
            name=op.f("ck_scan_feedback_rating_range"),
        ),
    )
    op.create_index(
        op.f("ix_scan_feedback_created_at"),
        "scan_feedback", ["created_at"], unique=False,
    )
    op.create_index(
        op.f("ix_scan_feedback_user_id"),
        "scan_feedback", ["user_id"], unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_scan_feedback_user_id"),
        table_name="scan_feedback",
    )
    op.drop_index(
        op.f("ix_scan_feedback_created_at"),
        table_name="scan_feedback",
    )
    op.drop_table("scan_feedback")