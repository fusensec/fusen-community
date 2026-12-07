"""Support ticket endpoints.

Public (rate limited, works signed-in or anonymous):
  POST /support            create a ticket
  GET  /support/mine       list the caller's own tickets

Admin:
  GET   /admin/support                    list every ticket
  PATCH /admin/support/{ticket_id}        update status / notes
  POST  /admin/support/{ticket_id}/reply  send a reply to the customer
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

from fastapi import (
    APIRouter, Depends, HTTPException, Query, Request, status,
)
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import (
    client_ip,
    current_user,
    current_user_optional,
    db_session,
    redis_client,
    require_admin,
)
from cloud.db.models.support_ticket import SupportTicket
from cloud.db.models.user import User
from cloud.schemas.support import (
    SupportTicketAdminOut,
    SupportTicketAdminPatch,
    SupportTicketIn,
    SupportTicketOut,
    SupportTicketReplyIn,
)
from cloud.services import rate_limit_service
from cloud.settings import get_settings

logger = logging.getLogger(__name__)
router = APIRouter(tags=["support"])


# ----------------------------------------------------------------
# Notification email builder (operator → ticket)
# ----------------------------------------------------------------
def _build_support_notification(ticket, settings) -> tuple[str, str]:
    """Return (plain_text, html) for the support notification email."""
    import html as html_mod

    esc = html_mod.escape
    tid = ticket.id
    email = esc(ticket.email or "")
    full_name = esc(ticket.full_name or "")
    company = esc(ticket.company or "—")
    source = esc(ticket.source or "—")
    category = esc(ticket.category or "question")
    subject = esc(ticket.subject or "")
    message = esc(ticket.message or "")

    admin_url = f"{settings.public_url}/admin#ticket-{tid}"

    badge_colors = {
        "bug": "#dc2626",
        "billing": "#f59e0b",
        "question": "#0ea5e9",
        "feedback": "#8b5cf6",
        "other": "#64748b",
    }
    badge = badge_colors.get(ticket.category or "", "#64748b")

    text = (
        f"New support ticket #{tid}\n"
        f"\n"
        f"From:     {ticket.full_name or '—'} <{ticket.email}>\n"
        f"Company:  {ticket.company or '—'}\n"
        f"Source:   {ticket.source or '—'}\n"
        f"Category: {ticket.category or '—'}\n"
        f"Subject:  {ticket.subject}\n"
        f"\n"
        f"{ticket.message}\n"
        f"\n"
        f"---\n"
        f"Reply to:      {ticket.email}\n"
        f"View in admin: {admin_url}\n"
    )

    html = f"""\
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#020617;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#020617;padding:32px 16px;">
    <tr>
      <td align="center">
        <table width="620" cellpadding="0" cellspacing="0" style="background:#0f172a;border-radius:12px;border:1px solid #1e293b;">
          <tr>
            <td style="padding:32px;">
              <table cellpadding="0" cellspacing="0" style="margin-bottom:20px;">
                <tr>
                  <td style="vertical-align:middle;padding-right:10px;">
                    <span style="display:inline-block;background:#0ea5e9;color:#ffffff;font-size:11px;font-weight:700;letter-spacing:0.5px;padding:3px 8px;border-radius:4px;text-transform:uppercase;">
                      Fusen Support
                    </span>
                  </td>
                  <td style="vertical-align:middle;">
                    <span style="color:#475569;font-size:13px;font-family:ui-monospace,Menlo,monospace;">
                      #{tid}
                    </span>
                  </td>
                </tr>
              </table>

              <h1 style="color:#ffffff;font-size:20px;margin:0 0 8px;font-weight:700;line-height:1.3;">
                {subject}
              </h1>

              <table cellpadding="0" cellspacing="0" style="margin-bottom:20px;">
                <tr>
                  <td style="background:{badge};border-radius:4px;padding:3px 10px;">
                    <span style="color:#ffffff;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;">
                      {category}
                    </span>
                  </td>
                </tr>
              </table>

              <table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0e17;border:1px solid #1e293b;border-radius:8px;padding:0;margin-bottom:20px;">
                <tr>
                  <td style="padding:12px 16px;border-bottom:1px solid #1e293b;width:90px;">
                    <span style="color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px;">From</span>
                  </td>
                  <td style="padding:12px 16px;border-bottom:1px solid #1e293b;">
                    <span style="color:#e2e8f0;font-size:13px;">{full_name or '—'}</span>
                    <span style="color:#94a3b8;font-size:13px;">&lt;{email}&gt;</span>
                  </td>
                </tr>
                <tr>
                  <td style="padding:12px 16px;border-bottom:1px solid #1e293b;">
                    <span style="color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px;">Company</span>
                  </td>
                  <td style="padding:12px 16px;border-bottom:1px solid #1e293b;">
                    <span style="color:#e2e8f0;font-size:13px;">{company}</span>
                  </td>
                </tr>
                <tr>
                  <td style="padding:12px 16px;">
                    <span style="color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px;">Source</span>
                  </td>
                  <td style="padding:12px 16px;">
                    <span style="color:#e2e8f0;font-size:13px;">{source}</span>
                  </td>
                </tr>
              </table>

              <p style="color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px;margin:0 0 8px;">
                Message
              </p>
              <table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0e17;border-left:3px solid #0ea5e9;border-radius:4px;margin-bottom:24px;">
                <tr>
                  <td style="padding:14px 16px;">
                    <pre style="color:#e2e8f0;font-family:ui-monospace,Menlo,monospace;font-size:12.5px;line-height:1.6;margin:0;white-space:pre-wrap;word-break:break-word;">{message}</pre>
                  </td>
                </tr>
              </table>

              <table cellpadding="0" cellspacing="0" style="margin-top:24px;">
                <tr>
                  <td style="padding-right:8px;">
                    <a href="mailto:{email}" style="display:inline-block;background:#0ea5e9;color:#ffffff;text-decoration:none;font-weight:600;font-size:13px;padding:10px 18px;border-radius:6px;">
                      Reply to {full_name or 'sender'}
                    </a>
                  </td>
                  <td>
                    <a href="{admin_url}" style="display:inline-block;background:transparent;color:#94a3b8;text-decoration:none;font-weight:500;font-size:13px;padding:10px 18px;border-radius:6px;border:1px solid #334155;">
                      Open in admin
                    </a>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="padding:16px 32px;background:#0a0e17;border-top:1px solid #1e293b;border-radius:0 0 12px 12px;">
              <p style="color:#475569;font-size:11px;margin:0;">
                Sent by Fusen. Reply directly to this email to reach the customer.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""

    return text, html


# ----------------------------------------------------------------
# Reply email builder (operator → customer)
# ----------------------------------------------------------------
def _build_support_reply(
    ticket, reply_text: str, settings,
) -> tuple[str, str]:
    """Return (plain_text, html) for the reply email to the customer."""
    import html as html_mod

    esc = html_mod.escape
    tid = ticket.id
    customer_name = esc(ticket.full_name or "there")
    original_subject = esc(ticket.subject or "")
    reply_html = esc(reply_text).replace("\n", "<br/>")
    reply_text_plain = reply_text

    # Plain text: the reply, a short sign-off, and a thread marker
    # that keeps the ticket number visible in the customer's inbox.
    text = (
        f"Hi {ticket.full_name or 'there'},\n"
        f"\n"
        f"{reply_text_plain}\n"
        f"\n"
        f"—\n"
        f"Fusen Support\n"
        f"\n"
        f"Ticket #{tid}: {original_subject}\n"
        f"Reply to this email to continue the conversation.\n"
    )

    html = f"""\
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#020617;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#020617;padding:32px 16px;">
    <tr>
      <td align="center">
        <table width="620" cellpadding="0" cellspacing="0" style="background:#0f172a;border-radius:12px;border:1px solid #1e293b;">
          <tr>
            <td style="padding:32px;">

              <table cellpadding="0" cellspacing="0" style="margin-bottom:24px;">
                <tr>
                  <td style="vertical-align:middle;padding-right:10px;">
                    <div style="width:32px;height:32px;border-radius:50%;border:2.5px solid #0ea5e9;box-sizing:border-box;text-align:center;line-height:27px;color:#0369a1;font-weight:700;font-size:18px;font-family:Arial,Helvetica,sans-serif;">F</div>
                  </td>
                  <td style="vertical-align:middle;">
                    <span style="color:#ffffff;font-weight:600;font-size:18px;letter-spacing:-0.5px;">Fusen Support</span>
                  </td>
                </tr>
              </table>

              <p style="color:#e2e8f0;font-size:15px;line-height:1.6;margin:0 0 20px;">
                Hi {customer_name},
              </p>

              <table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0e17;border-left:3px solid #0ea5e9;border-radius:4px;margin:0 0 24px;">
                <tr>
                  <td style="padding:16px 18px;">
                    <div style="color:#e2e8f0;font-size:14px;line-height:1.65;white-space:pre-wrap;word-break:break-word;">{reply_html}</div>
                  </td>
                </tr>
              </table>

              <p style="color:#94a3b8;font-size:14px;line-height:1.6;margin:0 0 4px;">
                —<br/>
                Fusen Support
              </p>
            </td>
          </tr>
          <tr>
            <td style="padding:16px 32px;background:#0a0e17;border-top:1px solid #1e293b;border-radius:0 0 12px 12px;">
              <p style="color:#475569;font-size:11px;margin:0;line-height:1.5;">
                Ticket <span style="color:#64748b;font-family:ui-monospace,Menlo,monospace;">#{tid}</span>
                · {original_subject}<br/>
                Reply directly to this email to continue the conversation.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""

    return text, html


# ----------------------------------------------------------------
# User-facing
# ----------------------------------------------------------------
@router.post(
    "/support",
    response_model=SupportTicketOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_ticket(
    payload: SupportTicketIn,
    request: Request,
    user: Optional[User] = Depends(current_user_optional),
    db: AsyncSession = Depends(db_session),
    redis=Depends(redis_client),
):
    """Create a support ticket.

    Works for signed-in users and anonymous visitors. When signed
    in, the caller's account values override whatever the client
    sent for email / full_name / company.

    Rate limited per IP: 5 tickets per hour.
    """
    ip = client_ip(request)
    allowed, _ = await rate_limit_service._check_window(
        redis, f"rl:support:ip:{ip or 'unknown'}", 5, 3600,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many support requests from this IP. Try again later.",
        )

    category = (payload.category or "question").strip().lower()
    if category not in {"question", "bug", "feedback", "billing", "other"}:
        category = "other"

    if user is not None:
        email = user.email
        full_name = user.full_name or ""
        company = user.company or ""
        source = "dashboard"
        user_id = user.id
    else:
        if not payload.email:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Email is required for anonymous support requests.",
            )
        email = str(payload.email).lower().strip()
        full_name = (payload.full_name or "").strip()
        company = (payload.company or "").strip()
        source = "marketing"
        user_id = None

    ticket = SupportTicket(
        user_id=user_id,
        email=email,
        full_name=full_name,
        company=company,
        subject=payload.subject.strip(),
        category=category,
        message=payload.message.strip(),
        status="open",
        priority="normal",
        admin_notes="",
        source=source,
        actor_ip=ip or "",
        user_agent=(request.headers.get("user-agent") or "")[:500],
    )
    db.add(ticket)

    try:
        await db.commit()
        await db.refresh(ticket)
    except Exception:
        logger.exception(
            "Support ticket commit failed for %s", email,
        )
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not save your message. Please try again.",
        )

    logger.info(
        "Support ticket #%d from %s (%s, source=%s)",
        ticket.id, email, category, source,
    )

    settings = get_settings()
    if settings.support_notify_email:
        try:
            from cloud.services.email_service import send_email

            body_text, body_html = _build_support_notification(
                ticket, settings,
            )
            await send_email(
                to=settings.support_notify_email,
                subject=(
                    f"[Fusen Support] #{ticket.id} "
                    f"{ticket.subject[:60]}"
                ),
                body_text=body_text,
                body_html=body_html,
            )
        except Exception as e:
            logger.warning(
                "Support notification failed: %s", e,
            )

    return SupportTicketOut.model_validate(ticket)


@router.get("/support/mine", response_model=list[SupportTicketOut])
async def list_my_tickets(
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
):
    """List the caller's own support tickets, newest first."""
    q = (
        select(SupportTicket)
        .where(SupportTicket.user_id == user.id)
        .order_by(desc(SupportTicket.created_at))
        .limit(50)
    )
    rows = list((await db.execute(q)).scalars().all())
    return [SupportTicketOut.model_validate(r) for r in rows]


# ----------------------------------------------------------------
# Admin
# ----------------------------------------------------------------
@router.get("/admin/support")
async def admin_list_tickets(
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
):
    q = select(SupportTicket).order_by(desc(SupportTicket.created_at))
    cq = select(func.count()).select_from(SupportTicket)
    if status_filter:
        q = q.where(SupportTicket.status == status_filter)
        cq = cq.where(SupportTicket.status == status_filter)
    q = q.limit(limit).offset(offset)
    rows = list((await db.execute(q)).scalars().all())
    total = int((await db.execute(cq)).scalar_one())
    return {
        "items": [
            SupportTicketAdminOut.model_validate(r).model_dump(mode="json")
            for r in rows
        ],
        "total": total,
    }


@router.patch(
    "/admin/support/{ticket_id}",
    response_model=SupportTicketAdminOut,
)
async def admin_patch_ticket(
    ticket_id: int,
    payload: SupportTicketAdminPatch,
    _: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
):
    ticket = (
        await db.execute(
            select(SupportTicket).where(SupportTicket.id == ticket_id)
        )
    ).scalar_one_or_none()
    if ticket is None:
        raise HTTPException(404, "Ticket not found.")

    if payload.status is not None:
        s = payload.status.strip().lower()
        if s in {"open", "in_progress", "resolved", "closed"}:
            ticket.status = s
            if s in {"resolved", "closed"} and ticket.resolved_at is None:
                ticket.resolved_at = datetime.now(timezone.utc)
            elif s in {"open", "in_progress"}:
                ticket.resolved_at = None

    if payload.priority is not None:
        p = payload.priority.strip().lower()
        if p in {"low", "normal", "high"}:
            ticket.priority = p

    if payload.admin_notes is not None:
        ticket.admin_notes = payload.admin_notes[:5000]

    await db.commit()
    await db.refresh(ticket)
    return SupportTicketAdminOut.model_validate(ticket)


@router.post(
    "/admin/support/{ticket_id}/reply",
    response_model=SupportTicketAdminOut,
)
async def admin_reply_ticket(
    ticket_id: int,
    payload: SupportTicketReplyIn,
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(db_session),
):
    """Send a reply to the customer and record it on the ticket.

    The email is sent to the address on the ticket with Reply-To
    set to the configured support inbox, so the customer's response
    comes back to the operator rather than to noreply@. The reply
    text is appended to ``admin_notes`` with a timestamp so the
    next admin who opens the ticket sees the conversation history.
    """
    ticket = (
        await db.execute(
            select(SupportTicket).where(SupportTicket.id == ticket_id)
        )
    ).scalar_one_or_none()
    if ticket is None:
        raise HTTPException(404, "Ticket not found.")

    reply_text = payload.message.strip()
    if not reply_text:
        raise HTTPException(400, "Reply message cannot be empty.")

    settings = get_settings()
    from cloud.services.email_service import send_email

    body_text, body_html = _build_support_reply(
        ticket, reply_text, settings,
    )

    # Reply-To: the operator's inbox, so a customer hitting Reply
    # lands back in the support queue. Falls back to the From
    # address if no support_notify_email is configured.
    reply_to = settings.support_notify_email or None

    try:
        await send_email(
            to=ticket.email,
            subject=(
                f"[Fusen Support] Re: #{ticket.id} "
                f"{ticket.subject[:60]}"
            ),
            body_text=body_text,
            body_html=body_html,
            reply_to=reply_to,
        )
    except Exception as e:
        logger.exception(
            "Failed to send reply for ticket %d to %s",
            ticket.id, ticket.email,
        )
        raise HTTPException(
            500, "Could not send the reply. Check the SMTP logs.",
        )

    # Record the reply on the ticket itself so the admin sees the
    # history the next time they open it. Capped so a long thread
    # cannot grow the column unbounded.
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    record = f"\n\n[Reply sent {timestamp} by {admin.email}]\n{reply_text}"
    combined = (ticket.admin_notes or "") + record
    ticket.admin_notes = combined[-10000:]

    # Move "open" → "in_progress" once the admin has engaged.
    if ticket.status == "open":
        ticket.status = "in_progress"

    await db.commit()
    await db.refresh(ticket)

    logger.info(
        "Support reply sent: ticket=%d to=%s by=%s",
        ticket.id, ticket.email, admin.email,
    )

    return SupportTicketAdminOut.model_validate(ticket)