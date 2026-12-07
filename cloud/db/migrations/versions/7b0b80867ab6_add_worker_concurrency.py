"""add worker concurrency

Revision ID: 7b0b80867ab6
Revises: e0f2aedb4391
Create Date: 2026-10-03 17:14:57.608983
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '7b0b80867ab6'
down_revision: Union[str, None] = 'e0f2aedb4391'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Add with a server default so existing rows get a value.
    op.add_column(
        "global_trial_config",
        sa.Column(
            "worker_concurrency",
            sa.Integer(),
            nullable=False,
            server_default="1",
        ),
    )
    # Drop the default so future inserts must specify a value.
    op.alter_column(
        "global_trial_config",
        "worker_concurrency",
        server_default=None,
    )


def downgrade() -> None:
    op.drop_column("global_trial_config", "worker_concurrency")