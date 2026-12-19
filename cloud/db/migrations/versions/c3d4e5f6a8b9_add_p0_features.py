"""Add scan schedules, SBOM key, acceptance workflow and IAC enum.

Revision ID: c3d4e5f6a8b9
Revises: b2c3d4e5f6a8
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PG_UUID

revision = "c3d4e5f6a8b9"
down_revision = "b2c3d4e5f6a8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TYPE scan_type ADD VALUE IF NOT EXISTS 'IAC'")
    op.execute("ALTER TYPE scan_type ADD VALUE IF NOT EXISTS 'iac'")
    op.add_column("scans", sa.Column("report_sbom_key", sa.String(512), nullable=True))
    op.add_column("findings", sa.Column("accepted_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column("findings", sa.Column("accepted_by", PG_UUID(as_uuid=True), nullable=True))
    op.add_column("findings", sa.Column("accept_reason", sa.Text, server_default="", nullable=False))
    op.create_table(
        "scan_schedules",
        sa.Column("id", PG_UUID(as_uuid=True), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("user_id", PG_UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("org_id", PG_UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("scan_type", sa.String(30), nullable=False),
        sa.Column("target", sa.Text, nullable=False),
        sa.Column("repo_name", sa.String(512), nullable=False),
        sa.Column("cron", sa.String(100), nullable=False, server_default="0 3 * * *"),
        sa.Column("enabled", sa.Boolean, server_default=sa.true(), nullable=False),
        sa.Column("scan_config", sa.JSON, server_default="{}", nullable=False),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("scan_schedules")
    op.drop_column("findings", "accept_reason")
    op.drop_column("findings", "accepted_by")
    op.drop_column("findings", "accepted_until")
    op.drop_column("scans", "report_sbom_key")
