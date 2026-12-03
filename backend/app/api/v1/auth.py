from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContextDep, CurrentUser, DBSession
from app.core.config import settings
from app.core.errors import AppError, ConflictError
from app.core.rate_limit import rate_limiter
from app.core.security import (
    generate_token,
    hash_password,
    hash_token,
    session_expiry,
    verify_password,
)
from app.models import AuthSession, PasswordResetToken, User, UserSettings
from app.schemas.auth import (
    AuthResponse,
    ChangePasswordRequest,
    ForgotPasswordRequest,
    ForgotResponse,
    LoginRequest,
    MeOut,
    PreferencesUpdate,
    ProfileUpdate,
    RegisterRequest,
    RegisterResponse,
    ResetPasswordRequest,
    SessionOut,
    SetupStatus,
    UserOut,
)
from app.schemas.common import Message
from app.services.audit import client_ip, record_audit
from app.services.config_service import get_bool_config, send_reset_email
from app.core.database import utcnow

router = APIRouter(prefix="/auth", tags=["Authentication"])

# A real Argon2 hash used only to equalize failed-login timing for unknown accounts.
_DUMMY_HASH = hash_password("sudodesk-dummy-password-not-a-real-credential")


def _set_session_cookie(response: Response, token: str, max_age_seconds: int) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=token,
        max_age=max_age_seconds,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def _user_out(user: User) -> UserOut:
    return UserOut.model_validate(user)


def _permissions(user: User) -> list[str]:
    perms = ["tools:use", "jobs:manage", "reports:manage", "terminal:use", "files:upload"]
    if user.role == "admin":
        perms += [
            "admin:users",
            "admin:tools",
            "admin:system",
            "admin:audit",
            "admin:config",
        ]
    return perms


@router.get("/setup-status", response_model=SetupStatus)
async def setup_status(db: DBSession) -> SetupStatus:
    count = (await db.execute(select(func.count()).select_from(User))).scalar_one()
    enabled = await get_bool_config(db, "allow_registration", settings.allow_registration)
    return SetupStatus(needs_setup=count == 0, registration_enabled=enabled)


@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest, request: Request, db: DBSession) -> RegisterResponse:
    await rate_limiter.check(f"register:{client_ip(request)}", limit=10, window_seconds=3600)
    registration_enabled = await get_bool_config(db, "allow_registration", settings.allow_registration)
    if not registration_enabled:
        raise AppError(403, "registration_disabled", "Registration is currently disabled")
    email = str(payload.email).strip().lower()
    existing = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if existing is not None:
        raise ConflictError("An account with this email already exists")
    password_hash = await asyncio.to_thread(hash_password, payload.password)
    user = User(
        email=email,
        full_name=payload.full_name,
        password_hash=password_hash,
        role="user",
    )
    db.add(user)
    await db.flush()
    db.add(UserSettings(user_id=user.id, preferences={}))
    await record_audit(
        db,
        action="auth.register",
        request=request,
        user_id=user.id,
        resource_type="user",
        resource_id=user.id,
    )
    await db.commit()
    return RegisterResponse(message="Account created. Sign in to continue.", user=_user_out(user))


@router.post("/login", response_model=AuthResponse)
async def login(payload: LoginRequest, request: Request, response: Response, db: DBSession) -> AuthResponse:
    ip = client_ip(request)
    await rate_limiter.check(f"login-ip:{ip}", limit=20, window_seconds=60)
    email = str(payload.email).strip().lower()
    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if user is None:
        await record_audit(
            db,
            action="auth.login",
            request=request,
            status="failure",
            metadata={"email": email, "reason": "unknown_account"},
        )
        await db.commit()
        # Perform a dummy verification to reduce response-time account enumeration.
        await asyncio.to_thread(verify_password, payload.password, _DUMMY_HASH)
        raise AppError(401, "invalid_credentials", "Invalid email or password")

    now = datetime.now(timezone.utc)
    if user.locked_until is not None:
        locked = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
        if locked > now:
            await rate_limiter.check(f"login-account:{email}", limit=5, window_seconds=300)
            raise AppError(423, "account_temporarily_locked", "Too many failed attempts. Try again later.")

    if not user.is_active:
        raise AppError(403, "account_disabled", "This account is disabled")

    password_ok = await asyncio.to_thread(verify_password, payload.password, user.password_hash)
    if not password_ok:
        user.failed_login_count += 1
        if user.failed_login_count >= settings.login_max_attempts:
            user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
            user.failed_login_count = 0
        await record_audit(
            db,
            action="auth.login",
            request=request,
            user_id=user.id,
            status="failure",
            metadata={"email": email},
        )
        await db.commit()
        raise AppError(401, "invalid_credentials", "Invalid email or password")

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    session = AuthSession(
        user_id=user.id,
        token_hash="",
        csrf_token=generate_token(),
        user_agent=request.headers.get("user-agent", "")[:400],
        ip_address=ip,
        expires_at=session_expiry(settings.session_ttl_hours if payload.remember else 24),
    )
    token = generate_token()
    session.token_hash = hash_token(token)
    db.add(session)
    await record_audit(db, action="auth.login", request=request, user_id=user.id, resource_type="session")
    await db.commit()
    max_age = int((session.expires_at - now).total_seconds())
    _set_session_cookie(response, token, max_age)
    return AuthResponse(user=_user_out(user), csrf_token=session.csrf_token)


@router.get("/me", response_model=MeOut)
async def me(ctx: AuthContextDep, db: DBSession) -> MeOut:
    settings_row = await db.get(UserSettings, ctx.user.id)
    prefs = settings_row.preferences if settings_row else {}
    return MeOut(
        user=_user_out(ctx.user),
        csrf_token=ctx.session.csrf_token,
        preferences=prefs,
        permissions=_permissions(ctx.user),
    )


@router.post("/logout", response_model=Message)
async def logout(
    ctx: AuthContextDep,
    request: Request,
    response: Response,
    db: DBSession,
) -> Message:
    ctx.session.revoked_at = utcnow()
    await record_audit(db, action="auth.logout", request=request, user_id=ctx.user.id)
    await db.commit()
    response.delete_cookie(settings.session_cookie_name, path="/")
    return Message(message="Signed out")


@router.post("/forgot-password", response_model=ForgotResponse)
async def forgot_password(payload: ForgotPasswordRequest, request: Request, db: DBSession) -> ForgotResponse:
    await rate_limiter.check(f"forgot:{client_ip(request)}", limit=5, window_seconds=900)
    email = str(payload.email).strip().lower()
    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    reset_token: str | None = None
    generic = "If that account exists, a reset link has been sent."
    if user is not None and user.is_active:
        await db.execute(
            PasswordResetToken.__table__.update()
            .where(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None))
            .values(used_at=utcnow())
        )
        raw = generate_token()
        db.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_token(raw),
                expires_at=utcnow() + timedelta(minutes=30),
            )
        )
        await record_audit(db, action="auth.password_reset_requested", request=request, user_id=user.id)
        await db.commit()
        reset_url = f"{settings.frontend_url}/reset-password?token={raw}"
        send_reset_email(email, reset_url)
        if settings.is_dev and settings.expose_reset_token_in_dev:
            reset_token = raw
    else:
        await db.commit()
    return ForgotResponse(message=generic, reset_token=reset_token)


@router.post("/reset-password", response_model=Message)
async def reset_password(payload: ResetPasswordRequest, request: Request, db: DBSession) -> Message:
    await rate_limiter.check(f"reset:{client_ip(request)}", limit=10, window_seconds=900)
    record = (
        await db.execute(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token(payload.token))
        )
    ).scalar_one_or_none()
    if record is None or record.used_at is not None:
        raise AppError(400, "invalid_reset_token", "This reset link is invalid or has already been used")
    expires = record.expires_at if record.expires_at.tzinfo else record.expires_at.replace(tzinfo=timezone.utc)
    if expires <= utcnow():
        raise AppError(400, "expired_reset_token", "This reset link has expired")
    user = await db.get(User, record.user_id)
    if user is None or not user.is_active:
        raise AppError(400, "invalid_reset_token", "This reset link is invalid")
    user.password_hash = await asyncio.to_thread(hash_password, payload.new_password)
    user.failed_login_count = 0
    user.locked_until = None
    record.used_at = utcnow()
    await db.execute(
        AuthSession.__table__.update()
        .where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    await record_audit(db, action="auth.password_reset", request=request, user_id=user.id)
    await db.commit()
    return Message(message="Password updated. Sign in with your new password.")


@router.post("/change-password", response_model=Message)
async def change_password(
    payload: ChangePasswordRequest,
    ctx: AuthContextDep,
    request: Request,
    db: DBSession,
) -> Message:
    if not await asyncio.to_thread(verify_password, payload.current_password, ctx.user.password_hash):
        raise AppError(400, "invalid_current_password", "Current password is incorrect")
    if payload.current_password == payload.new_password:
        raise AppError(400, "same_password", "Choose a password that is different from your current one")
    ctx.user.password_hash = await asyncio.to_thread(hash_password, payload.new_password)
    now = utcnow()
    await db.execute(
        AuthSession.__table__.update()
        .where(
            AuthSession.user_id == ctx.user.id,
            AuthSession.id != ctx.session.id,
            AuthSession.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    await record_audit(db, action="auth.password_changed", request=request, user_id=ctx.user.id)
    await db.commit()
    return Message(message="Password updated. Other sessions have been signed out.")


@router.get("/sessions", response_model=list[SessionOut])
async def list_sessions(ctx: AuthContextDep, db: DBSession) -> list[SessionOut]:
    rows = (
        await db.execute(
            select(AuthSession)
            .where(
                AuthSession.user_id == ctx.user.id,
                AuthSession.revoked_at.is_(None),
                AuthSession.expires_at > utcnow(),
            )
            .order_by(AuthSession.last_seen_at.desc())
        )
    ).scalars().all()
    return [
        SessionOut(
            id=row.id,
            ip_address=row.ip_address,
            user_agent=row.user_agent,
            created_at=row.created_at,
            last_seen_at=row.last_seen_at,
            expires_at=row.expires_at,
            current=row.id == ctx.session.id,
        )
        for row in rows
    ]


@router.delete("/sessions/{session_id}", response_model=Message)
async def revoke_session(
    session_id: str,
    ctx: AuthContextDep,
    request: Request,
    db: DBSession,
) -> Message:
    row = await db.get(AuthSession, session_id)
    if row is None or row.user_id != ctx.user.id:
        raise AppError(404, "not_found", "Session not found")
    if row.id == ctx.session.id:
        raise AppError(400, "cannot_revoke_current", "Use sign out to end the current session")
    row.revoked_at = utcnow()
    await record_audit(
        db, action="auth.session_revoked", request=request, user_id=ctx.user.id, resource_id=session_id
    )
    await db.commit()
    return Message(message="Session revoked")


@router.patch("/profile", response_model=UserOut)
async def update_profile(
    payload: ProfileUpdate,
    ctx: AuthContextDep,
    request: Request,
    db: DBSession,
) -> UserOut:
    ctx.user.full_name = payload.full_name
    await record_audit(db, action="auth.profile_updated", request=request, user_id=ctx.user.id)
    await db.commit()
    return _user_out(ctx.user)


@router.put("/preferences")
async def update_preferences(
    payload: PreferencesUpdate,
    ctx: AuthContextDep,
    db: DBSession,
) -> dict:
    if len(str(payload.preferences)) > 10_000:
        raise AppError(422, "validation_error", "Preferences payload is too large")
    row = await db.get(UserSettings, ctx.user.id)
    if row is None:
        row = UserSettings(user_id=ctx.user.id, preferences=payload.preferences)
        db.add(row)
    else:
        row.preferences = payload.preferences
    await db.commit()
    return {"message": "Preferences saved", "preferences": row.preferences}
