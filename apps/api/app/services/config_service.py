from __future__ import annotations

import asyncio
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models import SystemConfig

logger = logging.getLogger("sudodesk.config")

DEFAULTS: dict[str, tuple[Any, str]] = {
    "allow_registration": (settings.allow_registration, "Allow new user self-registration"),
    "authorized_targets": (settings.authorized_target_list, "Additional authorized hostnames or CIDRs"),
    "max_concurrent_jobs_per_user": (
        settings.max_concurrent_jobs_per_user,
        "Maximum simultaneously active jobs per user",
    ),
    "job_default_timeout_seconds": (settings.job_default_timeout_seconds, "Default job timeout in seconds"),
    "terminal_enabled": (settings.terminal_enabled, "Enable browser terminal sessions"),
    "max_upload_mb": (settings.max_upload_mb, "Maximum upload size in megabytes"),
}


async def seed_configs(db: AsyncSession) -> None:
    existing = {row.key for row in (await db.execute(select(SystemConfig))).scalars().all()}
    for key, (value, description) in DEFAULTS.items():
        if key not in existing:
            db.add(SystemConfig(key=key, value=value, description=description))


async def get_config(db: AsyncSession, key: str, fallback: Any = None) -> Any:
    row = await db.get(SystemConfig, key)
    if row is not None:
        return row.value
    if key in DEFAULTS:
        return DEFAULTS[key][0]
    return fallback


async def get_bool_config(db: AsyncSession, key: str, fallback: bool) -> bool:
    value = await get_config(db, key, fallback)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    if isinstance(value, (int, float)):
        return bool(value)
    return fallback


async def extra_authorized_targets(db: AsyncSession) -> list[str]:
    value = await get_config(db, "authorized_targets", [])
    if isinstance(value, list):
        return [str(v).strip().lower() for v in value if str(v).strip()]
    return []


async def set_config(db: AsyncSession, key: str, value: Any, user_id: str | None = None) -> SystemConfig:
    row = await db.get(SystemConfig, key)
    if row is None:
        row = SystemConfig(
            key=key,
            value=value,
            description=DEFAULTS.get(key, ("", ""))[1],
            updated_by=user_id,
        )
        db.add(row)
    else:
        row.value = value
        row.updated_by = user_id
    await db.flush()
    return row


async def all_configs(db: AsyncSession) -> list[SystemConfig]:
    return list((await db.execute(select(SystemConfig).order_by(SystemConfig.key))).scalars().all())


def send_reset_email(to_email: str, reset_url: str) -> None:
    """Send a password reset email if SMTP is configured; otherwise log safely."""
    if not settings.smtp_host:
        logger.info("password reset requested for %s; SMTP is not configured", to_email)
        return
    import smtplib
    from email.message import EmailMessage

    message = EmailMessage()
    message["Subject"] = "Reset your SudoDesk password"
    message["From"] = settings.smtp_from
    message["To"] = to_email
    message.set_content(
        "A password reset was requested for your SudoDesk account.\n\n"
        f"Reset link: {reset_url}\n\n"
        "If you did not request this, you can safely ignore the email. "
        "The link expires in 30 minutes."
    )

    def _send() -> None:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
            if settings.smtp_starttls:
                smtp.starttls()
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(message)

    try:
        asyncio.get_running_loop().run_in_executor(None, _send)
    except RuntimeError:
        _send()
    except Exception:
        logger.exception("failed to send password reset email")
