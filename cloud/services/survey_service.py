"""Post-trial survey: find expired trials, send emails, record responses."""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from string import Template
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.db.enums import TrialStatus
from cloud.db.models.trial import Trial
from cloud.db.models.trial_survey import TrialSurvey
from cloud.db.models.user import User
from cloud.services.email_service import send_email
from cloud.settings import get_settings
from cloud.utils.ids import new_token

logger = logging.getLogger(__name__)

_TEMPLATES_DIR = Path(__file__).parent.parent / "templates" / "emails"


def _render(name: str, ctx: dict) -> str:
    """Render an email template using ``string.Template`` syntax.

    Returns an empty string if the template is missing or a
    placeholder has no matching key in ``ctx``.
    """
    p = _TEMPLATES_DIR / name
    if not p.exists():
        logger.warning("Survey template missing: %s", p)
        return ""
    try:
        return Template(p.read_text(encoding="utf-8")).substitute(**ctx)
    except KeyError as e:
        logger.warning("Template %s missing placeholder: %s", name, e)
        return ""


async def send_pending_surveys(
    db: AsyncSession, *, limit: int = 50,
) -> int:
    """Find trials past expiry whose survey has not been sent yet.

    Sends one email per trial, creates a TrialSurvey row, and
    records the send timestamp on the trial. Returns the number of
    emails successfully sent.
    """
    now = datetime.now(timezone.utc)

    q = (
        select(Trial, User)
        .join(User, Trial.user_id == User.id)
        .where(Trial.expires_at < now)
        .where(Trial.survey_email_sent_at.is_(None))
        .where(Trial.status != TrialStatus.CANCELLED)
        .limit(limit)
    )
    rows = list((await db.execute(q)).all())

    settings = get_settings()
    sent = 0

    for trial, user in rows:
        try:
            token = new_token()
            survey = TrialSurvey(
                trial_id=trial.id,
                user_id=user.id,
                token=token,
            )
            db.add(survey)
            await db.flush()

            survey_url = f"{settings.public_url}/survey/{token}"
            ctx = {
                "full_name": user.full_name or "there",
                "survey_url": survey_url,
            }
            body_text = _render("trial_survey.txt", ctx)
            body_html = _render("trial_survey.html", ctx)

            await send_email(
                to=user.email,
                subject="How was your Fusen trial?",
                body_text=body_text or (
                    f"Please share your feedback: {survey_url}"
                ),
                body_html=body_html or None,
            )

            trial.survey_email_sent_at = now
            await db.commit()
            sent += 1
            logger.info(
                "Survey email sent: trial=%s user=%s",
                trial.id, user.email,
            )
        except Exception as e:
            logger.exception(
                "Survey email failed for trial %s: %s", trial.id, e,
            )
            await db.rollback()

    return sent


async def get_survey_by_token(
    db: AsyncSession, token: str,
) -> Optional[tuple[TrialSurvey, User]]:
    """Return (survey, user) for a valid token, or None."""
    if not token:
        return None
    row = (
        await db.execute(
            select(TrialSurvey, User)
            .join(User, TrialSurvey.user_id == User.id)
            .where(TrialSurvey.token == token)
        )
    ).one_or_none()
    return row


async def record_response(
    db: AsyncSession,
    survey: TrialSurvey,
    *,
    rating: int,
    nps: int,
    reason: str,
    comment: str,
    would_recommend: bool,
) -> None:
    """Write a submitted survey response."""
    survey.rating = max(1, min(5, rating))
    survey.nps = max(0, min(10, nps))
    survey.reason = reason[:100]
    survey.comment = comment[:5000]
    survey.would_recommend = would_recommend
    survey.submitted_at = datetime.now(timezone.utc)
    await db.commit()