"""add trial surveys

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-10-06 10:00:00.000000

The upgrade uses ``IF NOT EXISTS`` on every step so the migration is
idempotent: it can be applied to a fresh database (creates the
schema) or to a database where the tables were created by hand
(no-op). This makes it safe to run against the current dev DB and
any fresh VPS install.
"""
from typing import Sequence, Union

from alembic import op


revision: str = "c3d4e5f6a7b8"
down_revision: Union[str, None] = "b2c3d4e5f6a7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- trial_surveys table ---
    op.execute("""
        CREATE TABLE IF NOT EXISTS trial_surveys (
            id BIGSERIAL PRIMARY KEY,
            trial_id UUID NOT NULL REFERENCES trials(id) ON DELETE CASCADE,
            user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token VARCHAR(128) NOT NULL UNIQUE,
            rating INTEGER,
            nps INTEGER,
            reason VARCHAR(100) NOT NULL DEFAULT '',
            comment TEXT NOT NULL DEFAULT '',
            would_recommend BOOLEAN,
            submitted_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            CONSTRAINT uq_trial_surveys_trial_id UNIQUE (trial_id)
        )
    """)
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_trial_surveys_user_id "
        "ON trial_surveys(user_id)"
    )

    # --- trials.survey_email_sent_at column ---
    op.execute(
        "ALTER TABLE trials "
        "ADD COLUMN IF NOT EXISTS survey_email_sent_at TIMESTAMPTZ"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_trials_survey_email_sent_at "
        "ON trials(survey_email_sent_at)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_trials_survey_email_sent_at")
    op.execute("ALTER TABLE trials DROP COLUMN IF EXISTS survey_email_sent_at")
    op.execute("DROP INDEX IF EXISTS ix_trial_surveys_user_id")
    op.execute("DROP TABLE IF EXISTS trial_surveys")