from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.errors import AppError, ForbiddenError
from app.core.security import constant_time_equal, hash_token
from app.models import AuthSession, User, UserSettings

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class AuthContext:
    user: User
    session: AuthSession


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


async def get_auth_context(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> AuthContext:
    token = request.cookies.get(settings.session_cookie_name)
    if not token:
        raise AppError(401, "not_authenticated", "Authentication required")
    result = await db.execute(
        select(AuthSession, User)
        .join(User, User.id == AuthSession.user_id)
        .where(AuthSession.token_hash == hash_token(token))
    )
    row = result.first()
    if row is None:
        raise AppError(401, "invalid_session", "Your session is invalid or has expired")
    session, user = row
    now = datetime.now(timezone.utc)
    if session.revoked_at is not None or _aware(session.expires_at) <= now:
        raise AppError(401, "session_expired", "Your session has expired. Please sign in again.")
    if not user.is_active:
        raise AppError(403, "account_disabled", "This account is disabled")

    # CSRF protection for cookie-authenticated mutations.
    if request.method not in SAFE_METHODS:
        supplied = request.headers.get(settings.csrf_header_name)
        if not supplied or not constant_time_equal(supplied, session.csrf_token):
            raise AppError(403, "csrf_failed", "Missing or invalid CSRF token")

    if (now - _aware(session.last_seen_at)).total_seconds() > 300:
        session.last_seen_at = now
        await db.commit()

    return AuthContext(user=user, session=session)


async def get_current_user(
    ctx: Annotated[AuthContext, Depends(get_auth_context)],
) -> User:
    return ctx.user


async def require_admin(
    user: Annotated[User, Depends(get_current_user)],
) -> User:
    if user.role != "admin":
        raise ForbiddenError("Administrator access is required")
    return user


async def get_user_settings(
    ctx: Annotated[AuthContext, Depends(get_auth_context)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> UserSettings:
    row = await db.get(UserSettings, ctx.user.id)
    if row is None:
        row = UserSettings(user_id=ctx.user.id, preferences={})
        db.add(row)
        await db.flush()
    return row


CurrentUser = Annotated[User, Depends(get_current_user)]
AdminUser = Annotated[User, Depends(require_admin)]
AuthContextDep = Annotated[AuthContext, Depends(get_auth_context)]
DBSession = Annotated[AsyncSession, Depends(get_db)]
