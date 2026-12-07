"""add api keys

Revision ID: b8c9d0e1f2a3
Revises: f7a8b9c0d1e2
Create Date: 2026-10-21 14:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b8c9d0e1f2a3"
down_revision: Union[str, None] = "f7a8b9c0d1e2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "api_keys",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column(
            "key_hash", sa.String(length=128), nullable=False,
        ),
        sa.Column(
            "last_four", sa.String(length=4), nullable=False,
        ),
        sa.Column(
            "scope", sa.String(length=20), nullable=False,
        ),
        sa.Column(
            "expires_at", sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "last_used_at", sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "revoked_at", sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True),
            server_default=sa.text("now()"), nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"],
            name=op.f("fk_api_keys_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_api_keys")),
    )
    op.create_index(
        op.f("ix_api_keys_user_id"),
        "api_keys", ["user_id"], unique=False,
    )
    op.create_index(
        op.f("ix_api_keys_key_hash"),
        "api_keys", ["key_hash"], unique=True,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_api_keys_key_hash"), table_name="api_keys",
    )
    op.drop_index(
        op.f("ix_api_keys_user_id"), table_name="api_keys",
    )
    op.drop_table("api_keys")