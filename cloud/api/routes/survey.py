"""Public trial survey endpoints (no auth — token-gated)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import db_session
from cloud.schemas.survey import SurveyPublicOut, SurveySubmitIn
from cloud.services import survey_service

router = APIRouter(tags=["survey"])


@router.get("/survey/{token}", response_model=SurveyPublicOut)
async def get_survey(
    token: str,
    db: AsyncSession = Depends(db_session),
):
    """Return basic info for a survey, keyed by token."""
    row = await survey_service.get_survey_by_token(db, token)
    if row is None:
        raise HTTPException(404, "Survey not found.")
    survey, user = row
    return SurveyPublicOut(
        full_name=user.full_name or "",
        company=user.company,
        submitted_at=survey.submitted_at,
    )


@router.post(
    "/survey/{token}",
    response_model=SurveyPublicOut,
    status_code=status.HTTP_201_CREATED,
)
async def submit_survey(
    token: str,
    payload: SurveySubmitIn,
    db: AsyncSession = Depends(db_session),
):
    """Record a survey response. One submission per token."""
    row = await survey_service.get_survey_by_token(db, token)
    if row is None:
        raise HTTPException(404, "Survey not found.")
    survey, user = row
    if survey.submitted_at is not None:
        raise HTTPException(409, "Survey already submitted.")

    await survey_service.record_response(
        db, survey,
        rating=payload.rating,
        nps=payload.nps,
        reason=payload.reason,
        comment=payload.comment,
        would_recommend=payload.would_recommend,
    )
    return SurveyPublicOut(
        full_name=user.full_name or "",
        company=user.company,
        submitted_at=survey.submitted_at,
    )