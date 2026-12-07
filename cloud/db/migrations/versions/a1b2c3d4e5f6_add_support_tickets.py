"""add support tickets

Revision ID: a1b2c3d4e5f6
Revises: 7b0b80867ab6
Create Date: 2026-10-04 20:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, None] = "7b0b80867ab6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "support_tickets",
        sa.Column(
            "id", sa.BigInteger(), autoincrement=True, nullable=False,
        ),
        sa.Column("user_id", sa.UUID(), nullable=True),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("full_name", sa.String(length=200), nullable=False),
        sa.Column("company", sa.String(length=200), nullable=False),
        sa.Column("subject", sa.String(length=300), nullable=False),
        sa.Column("category", sa.String(length=50), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("priority", sa.String(length=20), nullable=False),
        sa.Column("admin_notes", sa.Text(), nullable=False),
        sa.Column("source", sa.String(length=30), nullable=False),
        sa.Column("actor_ip", sa.String(length=64), nullable=False),
        sa.Column("user_agent", sa.String(length=500), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
        ),
        sa.Column(
            "resolved_at", sa.DateTime(timezone=True), nullable=True,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"],
            name=op.f("fk_support_tickets_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint(
            "id", name=op.f("pk_support_tickets"),
        ),
    )
    op.create_index(
        op.f("ix_support_tickets_user_id"),
        "support_tickets", ["user_id"], unique=False,
    )
    op.create_index(
        op.f("ix_support_tickets_email"),
        "support_tickets", ["email"], unique=False,
    )
    op.create_index(
        op.f("ix_support_tickets_category"),
        "support_tickets", ["category"], unique=False,
    )
    op.create_index(
        op.f("ix_support_tickets_status"),
        "support_tickets", ["status"], unique=False,
    )
    op.create_index(
        op.f("ix_support_tickets_created_at"),
        "support_tickets", ["created_at"], unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_support_tickets_created_at"),
        table_name="support_tickets",
    )
    op.drop_index(
        op.f("ix_support_tickets_status"),
        table_name="support_tickets",
    )
    op.drop_index(
        op.f("ix_support_tickets_category"),
        table_name="support_tickets",
    )
    op.drop_index(
        op.f("ix_support_tickets_email"),
        table_name="support_tickets",
    )
    op.drop_index(
        op.f("ix_support_tickets_user_id"),
        table_name="support_tickets",
    )
    op.drop_table("support_tickets")