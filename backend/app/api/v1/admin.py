from __future__ import annotations

import ipaddress
import re
from datetime import timedelta

from fastapi import APIRouter, Query, Request
from sqlalchemy import func, or_, select

from app.api.deps import AdminUser, CurrentUser, DBSession
from app.core.config import settings
from app.core.constants import ACTIVE_JOB_STATUSES, TerminalStatus
from app.core.database import utcnow
from app.core.errors import ConflictError, NotFoundError, ValidationAppError
from app.models import AuditLog, Job, Report, TerminalSession, Tool, ToolCategory, User
from app.schemas.admin import (
    AdminStatsOut,
    AdminSystemOut,
    AuditListOut,
    AuditLogOut,
    ConfigUpdateRequest,
    ResourceUsageOut,
    ServiceStatusOut,
    SystemConfigOut,
    UserListOut,
    UserUpdateRequest,
)
from app.schemas.common import Message
from app.schemas.tool import ToolAdminOut, ToolUpdateRequest
from app.services.audit import record_audit
from app.services.config_service import all_configs, set_config
from app.services.dashboard_service import build_system_status, terminal_health
from app.services.health_service import (
    collect_health,
    probe_redis,
    resource_usage,
    worker_capabilities,
)
from app.services.tool_service import compute_availability, serialize_tool

router = APIRouter(prefix="/admin", tags=["Administration"])

EDITABLE_CONFIG = {
    "allow_registration",
    "authorized_targets",
    "max_concurrent_jobs_per_user",
    "job_default_timeout_seconds",
    "terminal_enabled",
    "max_upload_mb",
}

_TARGET_RE = re.compile(r"^(?=.{1,253}$)(\*\.)?[a-z0-9*.-]+$")


@router.get("/stats", response_model=AdminStatsOut)
async def admin_stats(user: AdminUser, db: DBSession) -> AdminStatsOut:
    users_total = (await db.execute(select(func.count()).select_from(User))).scalar_one()
    users_active = (
        await db.execute(select(func.count()).select_from(User).where(User.is_active.is_(True)))
    ).scalar_one()
    admins = (
        await db.execute(
            select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True))
        )
    ).scalar_one()
    jobs_total = (await db.execute(select(func.count()).select_from(Job))).scalar_one()
    jobs_running = (
        await db.execute(
            select(func.count()).select_from(Job).where(Job.status.in_([s.value for s in ACTIVE_JOB_STATUSES]))
        )
    ).scalar_one()
    jobs_failed = (
        await db.execute(select(func.count()).select_from(Job).where(Job.status == "failed"))
    ).scalar_one()
    reports_total = (await db.execute(select(func.count()).select_from(Report))).scalar_one()
    tools = (await db.execute(select(Tool))).scalars().all()
    capabilities = (await worker_capabilities(db))[1]
    tools_enabled = sum(1 for tool in tools if tool.enabled)
    tools_available = sum(1 for tool in tools if compute_availability(tool, capabilities)[1])
    active_terminals = (
        await db.execute(
            select(func.count())
            .select_from(TerminalSession)
            .where(TerminalSession.status == TerminalStatus.ACTIVE.value)
        )
    ).scalar_one()
    return AdminStatsOut(
        users_total=users_total,
        users_active=users_active,
        admins=admins,
        jobs_total=jobs_total,
        jobs_running=jobs_running,
        jobs_failed=jobs_failed,
        reports_total=reports_total,
        tools_enabled=tools_enabled,
        tools_available=tools_available,
        active_terminal_sessions=active_terminals,
    )


@router.get("/users", response_model=UserListOut)
async def list_users(
    user: AdminUser,
    db: DBSession,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = Query(None, max_length=100),
    role: str | None = Query(None, pattern="^(admin|user)$"),
) -> UserListOut:
    conditions = []
    if search:
        needle = f"%{search.strip()}%"
        conditions.append(or_(User.email.ilike(needle), User.full_name.ilike(needle)))
    if role:
        conditions.append(User.role == role)
    count_stmt = select(func.count()).select_from(User)
    if conditions:
        count_stmt = count_stmt.where(*conditions)
    total = (await db.execute(count_stmt)).scalar_one()
    stmt = select(User).order_by(User.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    if conditions:
        stmt = stmt.where(*conditions)
    users = (await db.execute(stmt)).scalars().all()
    items = []
    for row in users:
        job_count = (
            await db.execute(select(func.count()).select_from(Job).where(Job.user_id == row.id))
        ).scalar_one()
        report_count = (
            await db.execute(select(func.count()).select_from(Report).where(Report.user_id == row.id))
        ).scalar_one()
        items.append(
            {
                "id": row.id,
                "email": row.email,
                "full_name": row.full_name,
                "role": row.role,
                "is_active": row.is_active,
                "created_at": row.created_at,
                "last_login_at": row.last_login_at,
                "job_count": job_count,
                "report_count": report_count,
            }
        )
    return UserListOut(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size,
    )


@router.patch("/users/{user_id}", response_model=dict)
async def update_user(
    user_id: str,
    payload: UserUpdateRequest,
    admin: AdminUser,
    request: Request,
    db: DBSession,
) -> dict:
    target = await db.get(User, user_id)
    if target is None:
        raise NotFoundError("User not found")
    if target.id == admin.id and (
        (payload.role is not None and payload.role != admin.role)
        or (payload.is_active is not None and payload.is_active is False)
    ):
        raise ConflictError("You cannot demote or disable your own administrator account")
    if target.role == "admin" and (payload.role == "user" or payload.is_active is False):
        active_admins = (
            await db.execute(
                select(func.count())
                .select_from(User)
                .where(User.role == "admin", User.is_active.is_(True), User.id != target.id)
            )
        ).scalar_one()
        if active_admins == 0:
            raise ConflictError("At least one active administrator must remain")
    changes = {}
    if payload.role is not None and payload.role != target.role:
        changes["role"] = {"from": target.role, "to": payload.role}
        target.role = payload.role
    if payload.is_active is not None and payload.is_active != target.is_active:
        changes["is_active"] = {"from": target.is_active, "to": payload.is_active}
        target.is_active = payload.is_active
        if not payload.is_active:
            from app.models import AuthSession

            await db.execute(
                AuthSession.__table__.update()
                .where(AuthSession.user_id == target.id, AuthSession.revoked_at.is_(None))
                .values(revoked_at=utcnow())
            )
    if payload.full_name is not None:
        cleaned = " ".join(payload.full_name.split())
        changes["full_name"] = {"from": target.full_name, "to": cleaned}
        target.full_name = cleaned
    await record_audit(
        db,
        action="admin.user_updated",
        request=request,
        user_id=admin.id,
        resource_type="user",
        resource_id=target.id,
        metadata={"changes": changes},
    )
    await db.commit()
    return {"message": "User updated", "user_id": target.id, "changes": changes}


@router.get("/tools", response_model=list[ToolAdminOut])
async def admin_tools(admin: AdminUser, db: DBSession) -> list[ToolAdminOut]:
    tools = (await db.execute(select(Tool).order_by(Tool.sort_order))).scalars().all()
    categories = {
        row.slug: row.name for row in (await db.execute(select(ToolCategory))).scalars().all()
    }
    capabilities = (await worker_capabilities(db))[1]
    output = []
    for row in tools:
        base = serialize_tool(row, row.id, categories.get(row.category_slug, row.category_slug), capabilities)
        payload = base.model_dump()
        payload.update({"created_at": row.created_at, "updated_at": row.updated_at})
        output.append(ToolAdminOut(**payload))
    return output


@router.patch("/tools/{tool_id}", response_model=ToolAdminOut)
async def admin_update_tool(
    tool_id: str,
    payload: ToolUpdateRequest,
    admin: AdminUser,
    request: Request,
    db: DBSession,
) -> ToolAdminOut:
    tool = await db.get(Tool, tool_id)
    if tool is None:
        raise NotFoundError("Tool not found")
    changes = {}
    if payload.enabled is not None and payload.enabled != tool.enabled:
        changes["enabled"] = {"from": tool.enabled, "to": payload.enabled}
        tool.enabled = payload.enabled
    if payload.notes is not None:
        notes = payload.notes.strip()[:2000]
        changes["notes"] = {"from": tool.notes[:200], "to": notes[:200]}
        tool.notes = notes
    await record_audit(
        db,
        action="admin.tool_updated",
        request=request,
        user_id=admin.id,
        resource_type="tool",
        resource_id=tool.id,
        metadata={"changes": changes},
    )
    await db.commit()
    category = await db.get(ToolCategory, tool.category_slug)
    capabilities = (await worker_capabilities(db))[1]
    base = serialize_tool(tool, tool.id, category.name if category else tool.category_slug, capabilities)
    data = base.model_dump()
    data.update({"created_at": tool.created_at, "updated_at": tool.updated_at})
    return ToolAdminOut(**data)


@router.get("/system", response_model=AdminSystemOut)
async def admin_system(admin: AdminUser, db: DBSession) -> AdminSystemOut:
    health = await collect_health(db)
    terminal = await terminal_health()
    services = [
        ServiceStatusOut(
            name="database",
            status="healthy" if health["database"]["ok"] else "unavailable",
            detail=health["database"]["detail"],
        ),
        ServiceStatusOut(
            name="redis",
            status="healthy" if health["redis"]["ok"] else "unavailable",
            detail=health["redis"]["detail"],
            latency_ms=health["redis"].get("latency_ms"),
        ),
        ServiceStatusOut(
            name="worker",
            status="healthy" if health["worker"]["ok"] else "unavailable",
            detail=health["worker"]["detail"],
            last_seen=health["worker"].get("last_seen"),
        ),
        ServiceStatusOut(name="terminal", status=terminal.status, detail=terminal.detail),
    ]
    tools = (await db.execute(select(Tool).order_by(Tool.sort_order))).scalars().all()
    categories = {
        row.slug: row.name for row in (await db.execute(select(ToolCategory))).scalars().all()
    }
    capabilities = health["worker"].get("capabilities", [])
    tool_rows = []
    for tool in tools:
        status, available, reason = compute_availability(tool, capabilities)
        tool_rows.append(
            {
                "id": tool.id,
                "name": tool.name,
                "category": categories.get(tool.category_slug, tool.category_slug),
                "enabled": tool.enabled,
                "available": available,
                "status": status,
                "reason": reason,
                "runtime": tool.runtime,
            }
        )
    active_jobs = (
        await db.execute(
            select(func.count()).select_from(Job).where(Job.status.in_([s.value for s in ACTIVE_JOB_STATUSES]))
        )
    ).scalar_one()
    active_terminals = (
        await db.execute(
            select(func.count())
            .select_from(TerminalSession)
            .where(TerminalSession.status == TerminalStatus.ACTIVE.value)
        )
    ).scalar_one()
    resources = resource_usage()
    return AdminSystemOut(
        environment=settings.environment,
        version=settings.version,
        services=services,
        resources=ResourceUsageOut(**resources),
        tools=tool_rows,
        worker_capabilities=capabilities,
        active_jobs=active_jobs,
        active_terminal_sessions=active_terminals,
        checked_at=utcnow(),
    )


@router.get("/audit", response_model=AuditListOut)
async def admin_audit(
    admin: AdminUser,
    db: DBSession,
    page: int = Query(1, ge=1),
    page_size: int = Query(30, ge=1, le=100),
    action: str | None = Query(None, max_length=80),
    search: str | None = Query(None, max_length=100),
    status_filter: str | None = Query(None, alias="status", max_length=20),
) -> AuditListOut:
    conditions = []
    if action:
        conditions.append(AuditLog.action == action)
    if status_filter:
        conditions.append(AuditLog.status == status_filter)
    if search:
        needle = f"%{search.strip()}%"
        conditions.append(or_(User.email.ilike(needle), AuditLog.action.ilike(needle), AuditLog.resource_id.ilike(needle)))
    count_stmt = select(func.count()).select_from(AuditLog).outerjoin(User, User.id == AuditLog.user_id)
    if conditions:
        count_stmt = count_stmt.where(*conditions)
    total = (await db.execute(count_stmt)).scalar_one()
    stmt = (
        select(AuditLog, User)
        .outerjoin(User, User.id == AuditLog.user_id)
        .order_by(AuditLog.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    if conditions:
        stmt = stmt.where(*conditions)
    rows = (await db.execute(stmt)).all()
    items = [
        AuditLogOut(
            id=log.id,
            action=log.action,
            resource_type=log.resource_type,
            resource_id=log.resource_id,
            status=log.status,
            ip_address=log.ip_address,
            user_agent=log.user_agent,
            metadata=log.metadata_json or {},
            created_at=log.created_at,
            user_email=account.email if account else None,
            user_name=account.full_name if account else None,
        )
        for log, account in rows
    ]
    return AuditListOut(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size,
    )


@router.get("/config", response_model=list[SystemConfigOut])
async def get_configs(admin: AdminUser, db: DBSession) -> list[SystemConfigOut]:
    rows = await all_configs(db)
    return [SystemConfigOut.model_validate(row) for row in rows]


def _validate_target_entry(entry: str) -> str:
    entry = entry.strip().lower()
    if not entry or len(entry) > 253:
        raise ValidationAppError("Authorized targets must be non-empty hostnames or CIDR ranges")
    if "/" in entry:
        try:
            ipaddress.ip_network(entry, strict=False)
            return entry
        except ValueError as exc:
            raise ValidationAppError(f"Invalid CIDR range: {entry}") from exc
    try:
        ipaddress.ip_address(entry)
        return entry
    except ValueError:
        pass
    if not _TARGET_RE.match(entry) or ".." in entry:
        raise ValidationAppError(f"Invalid authorized target: {entry}")
    return entry


@router.put("/config/{key}", response_model=SystemConfigOut)
async def update_config(
    key: str,
    payload: ConfigUpdateRequest,
    admin: AdminUser,
    request: Request,
    db: DBSession,
) -> SystemConfigOut:
    if key not in EDITABLE_CONFIG:
        raise ValidationAppError("This configuration key is not editable")
    value = payload.value
    if key in {"allow_registration", "terminal_enabled"}:
        if not isinstance(value, bool):
            raise ValidationAppError(f"{key} must be true or false")
    elif key == "authorized_targets":
        if not isinstance(value, list) or len(value) > 100:
            raise ValidationAppError("authorized_targets must be a list of at most 100 entries")
        value = [_validate_target_entry(str(entry)) for entry in value]
    elif key in {"max_concurrent_jobs_per_user", "job_default_timeout_seconds", "max_upload_mb"}:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValidationAppError(f"{key} must be an integer")
        limits = {
            "max_concurrent_jobs_per_user": (1, 20),
            "job_default_timeout_seconds": (30, 1800),
            "max_upload_mb": (1, 100),
        }[key]
        if not limits[0] <= value <= limits[1]:
            raise ValidationAppError(f"{key} must be between {limits[0]} and {limits[1]}")
    row = await set_config(db, key, value, admin.id)
    await record_audit(
        db,
        action="admin.config_updated",
        request=request,
        user_id=admin.id,
        resource_type="config",
        resource_id=key,
        metadata={"value": value if key != "authorized_targets" else f"{len(value)} entries"},
    )
    await db.commit()
    await db.refresh(row)
    return SystemConfigOut.model_validate(row)
