from __future__ import annotations

from fastapi import Request

from app.core.config import settings
from app.models import AuditLog
from app.core.database import AsyncSessionLocal


def client_ip(request: Request) -> str:
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()[:64]
    return request.client.host if request.client else "unknown"


async def record_audit(
    db,
    *,
    action: str,
    request: Request | None = None,
    user_id: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    status: str = "success",
    metadata: dict | None = None,
) -> None:
    entry = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        status=status,
        ip_address=client_ip(request) if request else None,
        user_agent=(request.headers.get("user-agent", "")[:400] if request else None),
        metadata_json=metadata or {},
    )
    db.add(entry)
    await db.flush()


async def record_audit_standalone(
    *,
    action: str,
    user_id: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    status: str = "success",
    metadata: dict | None = None,
) -> None:
    async with AsyncSessionLocal() as db:
        await record_audit(
            db,
            action=action,
            user_id=user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            status=status,
            metadata=metadata,
        )
        await db.commit()
