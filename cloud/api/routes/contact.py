"""Public contact form endpoint.

Admin lead management lives in ``cloud/api/routes/admin.py`` under
``/admin/leads``.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import (
    client_ip, db_session, redis_client,
)
from cloud.db.models.contact_lead import ContactLead
from cloud.schemas.contact import ContactIn, ContactOut
from cloud.services import rate_limit_service
from cloud.settings import get_settings

logger = logging.getLogger(__name__)
router = APIRouter(tags=["contact"])


@router.post(
    "/contact",
    response_model=ContactOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_contact(
    payload: ContactIn,
    request: Request,
    db: AsyncSession = Depends(db_session),
    redis=Depends(redis_client),
):
    """Public marketing form. Rate limited per IP."""
    ip = client_ip(request)
    allowed, _ = await rate_limit_service._check_window(
        redis, f"rl:contact:ip:{ip or 'unknown'}", 5, 3600,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests from this IP. Try again later.",
        )

    lead = ContactLead(
        full_name=payload.full_name.strip(),
        email=payload.email.lower().strip(),
        company=payload.company.strip(),
        role=payload.role.strip(),
        team_size=payload.team_size.strip(),
        interest=payload.interest.strip(),
        message=payload.message.strip(),
        actor_ip=ip or "",
        user_agent=(request.headers.get("user-agent") or "")[:500],
        status="new",
    )
    db.add(lead)
    await db.commit()
    await db.refresh(lead)

    logger.info(
        "Contact lead: %s <%s> from %s (interest=%s)",
        lead.full_name, lead.email, lead.company, lead.interest,
    )

    # --- Best-effort email to the sales inbox ------------------
    # Same pattern as support: the row is already committed, so a
    # broken SMTP connection here must not fail the request.
    settings = get_settings()
    if settings.sales_notify_email:
        try:
            from cloud.services.email_service import send_email

            body = (
                f"New contact form submission\n"
                f"\n"
                f"Name:      {lead.full_name}\n"
                f"Email:     {lead.email}\n"
                f"Company:   {lead.company}\n"
                f"Role:      {lead.role or '-'}\n"
                f"Team size: {lead.team_size or '-'}\n"
                f"Interest:  {lead.interest or '-'}\n"
                f"\n"
                f"Message:\n"
                f"{lead.message}\n"
                f"\n"
                f"---\n"
                f"Reply to: {lead.email}\n"
                f"View in admin: {settings.public_url}/admin\n"
            )
            await send_email(
                to=settings.sales_notify_email,
                subject=(
                    f"[Fusen Sales] {lead.full_name} "
                    f"from {lead.company or 'unknown'}"
                ),
                body_text=body,
            )
        except Exception as e:
            logger.warning(
                "Sales notification failed: %s", e,
            )

    return ContactOut.model_validate(lead)