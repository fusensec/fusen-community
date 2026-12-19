"""Add organisations, repo grouping and finding resolution state.

Revision ID: a1b2c3d4e5f7
Revises: d7e8f9a0b1c2
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID as PG_UUID

revision = "a1b2c3d4e5f7"
down_revision = "d7e8f9a0b1c2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", PG_UUID(as_uuid=True), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("slug", sa.String(100), nullable=False, unique=True, index=True),
        sa.Column("owner_user_id", PG_UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("is_active", sa.Boolean, server_default=sa.true(), nullable=False),
    )
    op.create_table(
        "memberships",
        sa.Column("id", PG_UUID(as_uuid=True), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("org_id", PG_UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("user_id", PG_UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("role", sa.String(30), server_default="member", nullable=False),
        sa.UniqueConstraint("org_id", "user_id", name="uq_membership_org_user"),
    )
    op.add_column("scans", sa.Column("repo_name", sa.String(512), nullable=True))
    op.create_index("ix_scans_repo_name", "scans", ["repo_name"])
    op.add_column("scans", sa.Column("org_id", PG_UUID(as_uuid=True), nullable=True))
    op.create_foreign_key("fk_scans_org_id_organizations", "scans", "organizations", ["org_id"], ["id"], ondelete="SET NULL")
    op.create_index("ix_scans_org_id", "scans", ["org_id"])
    op.add_column("findings", sa.Column("status", sa.String(20), server_default="OPEN", nullable=False))
    op.create_index("ix_findings_status", "findings", ["status"])
    op.add_column("findings", sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("findings", sa.Column("resolved_by", PG_UUID(as_uuid=True), nullable=True))
    op.add_column("findings", sa.Column("resolution_note", sa.Text, server_default="", nullable=False))


def downgrade() -> None:
    op.drop_column("findings", "resolution_note")
    op.drop_column("findings", "resolved_by")
    op.drop_column("findings", "resolved_at")
    op.drop_index("ix_findings_status", table_name="findings")
    op.drop_column("findings", "status")
    op.drop_index("ix_scans_org_id", table_name="scans")
    op.drop_constraint("fk_scans_org_id_organizations", "scans", type_="foreignkey")
    op.drop_column("scans", "org_id")
    op.drop_index("ix_scans_repo_name", table_name="scans")
    op.drop_column("scans", "repo_name")
    op.drop_table("memberships")
    op.drop_table("organizations")
