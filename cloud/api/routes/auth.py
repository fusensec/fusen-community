"""Auth endpoints."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from fastapi import (
    APIRouter, Depends, HTTPException, Request, Response, status,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from cloud.api.deps import (
    client_ip, current_user, db_session, redis_client,
)
from cloud.db.models.user import User
from cloud.schemas.auth import (
    ForgotPasswordIn,
    SignupIn,
    LoginIn,
    LoginOut,
    MeOut,
    MessageOut,
    ResendVerificationIn,
    ResetPasswordIn,
    SignupOut,
    VerifyEmailIn,
)
from cloud.schemas.mfa import (
    MFADisableIn,
    MFAEnableIn,
    MFASetupOut,
    MFAStatusOut,
    MFAVerifyIn,
)
from cloud.schemas.trial import TrialOut
from cloud.schemas.user import UserOut
from cloud.services import auth_service, mfa_service, rate_limit_service
from cloud.services.auth_service import AuthError
from cloud.services.audit_service import log_action
from cloud.services.disposable_emails import is_disposable
from cloud.services.email_service import (
    send_password_reset_email,
    send_verification_email,
)
from cloud.services.trial_service import (
    create_trial_for_user,
    get_or_create_global_config,
)
from cloud.settings import get_settings
from cloud.utils.security import (
    create_access_token,
    create_mfa_token,
    decode_access_token,
)

# Phase 1.1 additions
from cloud.schemas.api_key import ApiKeyCreateIn, ApiKeyCreatedOut, ApiKeyOut
from cloud.services import api_key_service


router = APIRouter(prefix="/auth", tags=["auth"])

_COOKIE_NAME = "access_token"


def _set_auth_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key=_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=settings.is_prod,
        samesite="lax",
        max_age=settings.jwt_expire_minutes * 60,
        path="/",
    )


def _clear_auth_cookie(response: Response) -> None:
    response.delete_cookie(_COOKIE_NAME, path="/")


@router.post(
    "/signup",
    response_model=SignupOut,
    status_code=status.HTTP_201_CREATED,
)
async def signup(
    payload: SignupIn,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(db_session),
    redis=Depends(redis_client),
) -> SignupOut:
    settings = get_settings()
    ip = client_ip(request)

    allowed, _ = await rate_limit_service.check_signup_rate_limit(
        redis, ip, settings.signup_rate_limit_per_hour,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many signups from this IP. Try again later.",
        )

    if settings.disposable_email_check and is_disposable(payload.email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Disposable email addresses are not allowed.",
        )

    try:
        user = await auth_service.signup(
            db,
            email=payload.email,
            password=payload.password,
            full_name=payload.full_name,
            company=payload.company,
            accept_terms=payload.accept_terms,
        )
    except AuthError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(e),
        )

    cfg = await get_or_create_global_config(db)
    trial = await create_trial_for_user(db, user, cfg)

    await send_verification_email(user.email, user.email_verify_token or "")

    await log_action(
        db,
        actor_user_id=user.id,
        actor_ip=ip,
        action="auth.signup",
        target_type="user",
        target_id=str(user.id),
        details={"email": user.email},
    )
    await db.commit()

    token = create_access_token(str(user.id))
    _set_auth_cookie(response, token)

    return SignupOut(
        user=UserOut.model_validate(user),
        trial=TrialOut.model_validate(trial),
    )


@router.post("/login", response_model=LoginOut)
async def login(
    payload: LoginIn,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(db_session),
    redis=Depends(redis_client),
) -> LoginOut:
    settings = get_settings()
    ip = client_ip(request)

    allowed, _ = await rate_limit_service.check_login_rate_limit(
        redis, ip, settings.login_rate_limit_per_hour,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again later.",
        )

    try:
        user = await auth_service.authenticate(
            db, payload.email, payload.password,
        )
    except AuthError as e:
        await log_action(
            db,
            actor_user_id=None,
            actor_ip=ip,
            action="auth.login_failed",
            target_type="user",
            target_id=payload.email,
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e),
        )

    if user.totp_enabled:
        await log_action(
            db,
            actor_user_id=user.id,
            actor_ip=ip,
            action="auth.login_mfa_pending",
            target_type="user",
            target_id=str(user.id),
        )
        await db.commit()
        return LoginOut(
            mfa_required=True,
            mfa_token=create_mfa_token(str(user.id)),
        )

    trial = user.trial
    if trial is None:
        cfg = await get_or_create_global_config(db)
        trial = await create_trial_for_user(db, user, cfg)

    await log_action(
        db,
        actor_user_id=user.id,
        actor_ip=ip,
        action="auth.login",
        target_type="user",
        target_id=str(user.id),
    )
    await db.commit()

    token = create_access_token(str(user.id))
    _set_auth_cookie(response, token)

    return LoginOut(
        mfa_required=False,
        user=UserOut.model_validate(user),
        trial=TrialOut.model_validate(trial),
    )


@router.post("/logout", response_model=MessageOut)
async def logout(
    request: Request,
    response: Response,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> MessageOut:
    await log_action(
        db,
        actor_user_id=user.id,
        actor_ip=client_ip(request),
        action="auth.logout",
        target_type="user",
        target_id=str(user.id),
    )
    await db.commit()
    _clear_auth_cookie(response)
    return MessageOut(detail="Logged out.")


@router.get("/me", response_model=MeOut)
async def me(user: User = Depends(current_user)) -> MeOut:
    trial = user.trial
    if trial is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="User has no trial.",
        )
    return MeOut(
        user=UserOut.model_validate(user),
        trial=TrialOut.model_validate(trial),
    )


@router.post("/verify-email", response_model=MessageOut)
async def verify_email(
    payload: VerifyEmailIn,
    db: AsyncSession = Depends(db_session),
) -> MessageOut:
    try:
        user = await auth_service.verify_email(db, payload.token)
    except AuthError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(e),
        )
    await log_action(
        db,
        actor_user_id=user.id,
        action="auth.email_verified",
        target_type="user",
        target_id=str(user.id),
    )
    await db.commit()
    return MessageOut(detail="Email verified.")


@router.post("/resend-verification", response_model=MessageOut)
async def resend_verification(
    payload: ResendVerificationIn,
    request: Request,
    db: AsyncSession = Depends(db_session),
    redis=Depends(redis_client),
) -> MessageOut:
    ip = client_ip(request)

    allowed_ip, _ = await rate_limit_service.check_signup_rate_limit(
        redis, f"resend-ip:{ip}", limit_per_hour=10,
    )
    if not allowed_ip:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many resend requests. Try again later.",
        )

    allowed_email, _ = await rate_limit_service.check_email_rate_limit(
        redis, f"resend:{payload.email}", limit_per_hour=3,
    )
    if not allowed_email:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many resend requests for this email. Try again in an hour.",
        )

    user = await auth_service.get_user_by_email(db, payload.email)
    if user is None:
        return MessageOut(
            detail="If that email is registered and unverified, a new link has been sent.",
        )

    if user.email_verified:
        return MessageOut(
            detail="This email is already verified. You can sign in.",
        )

    token = await auth_service.reissue_verification(db, user)
    await send_verification_email(user.email, token)

    await log_action(
        db,
        actor_user_id=user.id,
        actor_ip=ip,
        action="auth.verification_resent",
        target_type="user",
        target_id=str(user.id),
    )
    await db.commit()

    return MessageOut(
        detail="A new verification link has been sent. Check your inbox.",
    )


@router.post("/forgot-password", response_model=MessageOut)
async def forgot_password(
    payload: ForgotPasswordIn,
    request: Request,
    db: AsyncSession = Depends(db_session),
    redis=Depends(redis_client),
) -> MessageOut:
    ip = client_ip(request)
    await rate_limit_service.check_email_rate_limit(
        redis, payload.email, limit_per_hour=3,
    )

    token = await auth_service.issue_password_reset(db, payload.email)
    if token:
        await send_password_reset_email(payload.email, token)
        await log_action(
            db,
            actor_user_id=None,
            actor_ip=ip,
            action="auth.password_reset_requested",
            target_type="user",
            target_id=payload.email,
        )
        await db.commit()

    return MessageOut(
        detail="If that email is registered, a reset link has been sent.",
    )


@router.post("/reset-password", response_model=MessageOut)
async def reset_password(
    payload: ResetPasswordIn,
    request: Request,
    db: AsyncSession = Depends(db_session),
) -> MessageOut:
    try:
        user = await auth_service.reset_password(
            db, payload.token, payload.new_password,
        )
    except AuthError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(e),
        )
    await log_action(
        db,
        actor_user_id=user.id,
        actor_ip=client_ip(request),
        action="auth.password_reset_completed",
        target_type="user",
        target_id=str(user.id),
    )
    await db.commit()
    return MessageOut(
        detail="Password has been reset. You can now sign in.",
    )


@router.get("/mfa/required")
async def mfa_required_endpoint(
    user: User = Depends(current_user),
) -> dict:
    """Tell the frontend whether the user must enable MFA."""
    settings = get_settings()
    needs = bool(settings.require_mfa and not user.totp_enabled)
    return {"required": needs}


@router.get("/mfa/status", response_model=MFAStatusOut)
async def mfa_status(
    user: User = Depends(current_user),
) -> MFAStatusOut:
    return MFAStatusOut(
        enabled=bool(user.totp_enabled),
        verified_at=user.totp_verified_at,
        backup_codes_remaining=len(user.totp_backup_codes or []),
    )


@router.post("/mfa/setup", response_model=MFASetupOut)
async def mfa_setup(
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> MFASetupOut:
    if user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "MFA is already enabled. Disable it first if you "
                "want to set up a new device."
            ),
        )

    secret = mfa_service.generate_secret()
    url = mfa_service.otpauth_url(secret, user.email)
    qr = mfa_service.qr_data_url(url)
    plain_codes, hashed_codes = mfa_service.generate_backup_codes()

    user.totp_secret = secret
    user.totp_backup_codes = hashed_codes
    await db.commit()

    return MFASetupOut(
        secret=secret,
        otpauth_url=url,
        qr_data_url=qr,
        backup_codes=plain_codes,
    )


@router.post("/mfa/enable", response_model=MFAStatusOut)
async def mfa_enable(
    payload: MFAEnableIn,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> MFAStatusOut:
    if user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="MFA is already enabled.",
        )
    if not user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Run /auth/mfa/setup first.",
        )

    if not mfa_service.verify_totp(user.totp_secret, payload.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid code. Check your authenticator and try again.",
        )

    user.totp_enabled = True
    user.totp_verified_at = datetime.now(timezone.utc)
    await log_action(
        db,
        actor_user_id=user.id,
        action="user.mfa_enabled",
        target_type="user",
        target_id=str(user.id),
    )
    await db.commit()

    return MFAStatusOut(
        enabled=True,
        verified_at=user.totp_verified_at,
        backup_codes_remaining=len(user.totp_backup_codes or []),
    )


@router.post("/mfa/disable", response_model=MFAStatusOut)
async def mfa_disable(
    payload: MFADisableIn,
    request: Request,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> MFAStatusOut:
    from cloud.utils.security import verify_password

    if not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid password.",
        )

    user.totp_secret = None
    user.totp_enabled = False
    user.totp_backup_codes = []
    user.totp_verified_at = None

    await log_action(
        db,
        actor_user_id=user.id,
        actor_ip=client_ip(request),
        action="user.mfa_disabled",
        target_type="user",
        target_id=str(user.id),
    )
    await db.commit()

    return MFAStatusOut(
        enabled=False,
        verified_at=None,
        backup_codes_remaining=0,
    )


@router.post("/mfa/verify", response_model=LoginOut)
async def mfa_verify(
    payload: MFAVerifyIn,
    response: Response,
    request: Request,
    db: AsyncSession = Depends(db_session),
    redis=Depends(redis_client),
) -> LoginOut:
    ip = client_ip(request)

    settings = get_settings()
    allowed, _ = await rate_limit_service.check_login_rate_limit(
        redis, ip, settings.login_rate_limit_per_hour,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many attempts. Try again later.",
        )

    try:
        claims = decode_access_token(payload.mfa_token)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA session. Please sign in again.",
        )

    if claims.get("scope") != "mfa_pending":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA session.",
        )

    sub = claims.get("sub")
    if not sub:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA session.",
        )

    try:
        user_uuid = UUID(str(sub))
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA session.",
        )

    # --- Per-user+IP rate limit: 5 attempts per 5 minutes ------
    mfa_key = f"rl:mfa:verify:{user_uuid}:{ip or 'unknown'}"
    allowed_mfa, count = await rate_limit_service._check_window(
        redis, mfa_key, limit=5, window_seconds=300,
    )
    if not allowed_mfa:
        await log_action(
            db,
            actor_user_id=user_uuid,
            actor_ip=ip,
            action="auth.mfa_rate_limited",
            target_type="user",
            target_id=str(user_uuid),
            details={"attempts": count},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                "Too many code attempts. Wait 5 minutes before "
                "trying again."
            ),
        )

    user = await auth_service.get_user_by_id(db, user_uuid)
    if user is None or not user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA is not configured for this account.",
        )

    code = payload.code.strip().upper()
    ok = False

    if user.totp_secret and mfa_service.verify_totp(
        user.totp_secret, code,
    ):
        ok = True
    else:
        matched, remaining = mfa_service.consume_backup_code(
            user.totp_backup_codes or [], code,
        )
        if matched:
            user.totp_backup_codes = remaining
            await db.commit()
            ok = True

    if not ok:
        await log_action(
            db,
            actor_user_id=user.id,
            actor_ip=ip,
            action="auth.mfa_verify_failed",
            target_type="user",
            target_id=str(user.id),
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid code.",
        )

    trial = user.trial
    if trial is None:
        cfg = await get_or_create_global_config(db)
        trial = await create_trial_for_user(db, user, cfg)

    await log_action(
        db,
        actor_user_id=user.id,
        actor_ip=ip,
        action="auth.login",
        target_type="user",
        target_id=str(user.id),
        details={"mfa": True},
    )
    await db.commit()

    token = create_access_token(str(user.id))
    _set_auth_cookie(response, token)

    return LoginOut(
        mfa_required=False,
        user=UserOut.model_validate(user),
        trial=TrialOut.model_validate(trial),
    )


# ----------------------------------------------------------------
# API keys
# ----------------------------------------------------------------
@router.post(
    "/api-keys",
    response_model=ApiKeyCreatedOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_api_key(
    payload: ApiKeyCreateIn,
    request: Request,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> ApiKeyCreatedOut:
    """Create a new API key. The plaintext is returned once and
    never again — there is no recovery path.
    """
    if not user.email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email verification required.",
        )

    try:
        key, plaintext = await api_key_service.create_key(
            db,
            user=user,
            name=payload.name,
            scope=payload.scope,
            expires_at=payload.expires_at,
        )
    except api_key_service.ApiKeyError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(e),
        )

    await log_action(
        db,
        actor_user_id=user.id,
        actor_ip=client_ip(request),
        action="user.api_key_created",
        target_type="api_key",
        target_id=str(key.id),
        details={
            "name": key.name,
            "scope": key.scope,
            "last_four": key.last_four,
        },
    )
    await db.commit()

    return ApiKeyCreatedOut(
        **ApiKeyOut.model_validate(key).model_dump(),
        key=plaintext,
    )


@router.get("/api-keys", response_model=list[ApiKeyOut])
async def list_api_keys(
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> list[ApiKeyOut]:
    """List every key belonging to the caller, newest first."""
    keys = await api_key_service.list_keys(db, user.id)
    return [ApiKeyOut.model_validate(k) for k in keys]


@router.delete(
    "/api-keys/{key_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def revoke_api_key(
    key_id: UUID,
    request: Request,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(db_session),
) -> None:
    """Revoke a key. Idempotent — revoking an already-revoked
    key succeeds without error."""
    ok = await api_key_service.revoke_key(
        db, user=user, key_id=key_id,
    )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key not found.",
        )
    await log_action(
        db,
        actor_user_id=user.id,
        actor_ip=client_ip(request),
        action="user.api_key_revoked",
        target_type="api_key",
        target_id=str(key_id),
    )
    await db.commit()