from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.constants import ACTIVE_JOB_STATUSES, JobStatus
from app.core.database import utcnow
from app.models import Job, Report, Tool, User
from app.schemas.dashboard import (
    ActivityPoint,
    DashboardOverview,
    DashboardStats,
    HealthService,
    SystemStatusOut,
)
from app.services.config_service import get_config
from app.services.health_service import (
    probe_redis,
    resource_usage,
    worker_capabilities,
)
from app.services.job_service import job_to_out, job_to_summary
from app.services.tool_service import compute_availability, favorite_ids, list_categories, serialize_tool
from app.schemas.job import JobSummaryOut
from app.schemas.tool import ToolOut

PROCESS_STARTED_AT = utcnow()


def uptime_seconds() -> int:
    return int((utcnow() - PROCESS_STARTED_AT).total_seconds())


async def terminal_health() -> HealthService:
    if not settings.terminal_enabled:
        return HealthService(name="terminal", status="unavailable", detail="Terminal is disabled")
    if not settings.terminal_gateway_url:
        return HealthService(
            name="terminal",
            status="degraded",
            detail="Local safe emulator active (development mode). Deploy the terminal gateway for a full Linux PTY.",
        )
    import httpx

    http_url = settings.terminal_gateway_url.replace("ws://", "http://").replace("wss://", "https://").rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await client.get(f"{http_url}/health")
        if response.status_code == 200:
            return HealthService(name="terminal", status="healthy", detail="Terminal gateway responding")
        return HealthService(name="terminal", status="degraded", detail=f"Gateway returned HTTP {response.status_code}")
    except Exception:
        return HealthService(name="terminal", status="unavailable", detail="Terminal gateway is unreachable")


async def build_system_status(db: AsyncSession) -> SystemStatusOut:
    from app.core.database import check_database

    started = utcnow()
    db_ok = await check_database()
    db_latency = int((utcnow() - started).total_seconds() * 1000)
    redis_ok, redis_latency, redis_detail = await probe_redis()
    worker_ok, capabilities, worker_last_seen = await worker_capabilities(db)
    terminal = await terminal_health()

    tools = (await db.execute(select(Tool))).scalars().all()
    counts = {"available": 0, "unavailable": 0, "planned": 0, "disabled": 0}
    for tool in tools:
        status, _, _ = compute_availability(tool, capabilities)
        counts[status] = counts.get(status, 0) + 1

    worker = HealthService(
        name="worker",
        status="healthy" if worker_ok else "unavailable",
        detail=(
            f"Execution worker online; {len(capabilities)} binary integration(s) detected"
            if worker_ok
            else "No recent execution worker heartbeat"
        ),
        last_seen=worker_last_seen,
    )
    database = HealthService(
        name="database",
        status="healthy" if db_ok else "unavailable",
        latency_ms=db_latency,
        detail="Database responding" if db_ok else "Database connection failed",
    )
    redis = HealthService(
        name="redis",
        status="healthy" if redis_ok else "unavailable",
        latency_ms=redis_latency,
        detail=redis_detail,
    )
    overall = "healthy"
    if not db_ok or not worker_ok or terminal.status == "unavailable":
        overall = "degraded"
    if not db_ok:
        overall = "unhealthy"
    if settings.execution_mode == "celery" and not redis_ok:
        overall = "degraded"

    return SystemStatusOut(
        status=overall,
        version=settings.version,
        environment=settings.environment,
        uptime_seconds=uptime_seconds(),
        database=database,
        redis=redis,
        worker=worker,
        terminal=terminal,
        tools=counts,
        checked_at=utcnow(),
    )


async def build_dashboard(db: AsyncSession, user: User) -> DashboardOverview:
    capabilities = (await worker_capabilities(db))[1]
    tools = (await db.execute(select(Tool))).scalars().all()
    categories = await list_categories(db, user.id, capabilities)
    favorites_set = await favorite_ids(db, user.id)
    categories_by_slug = {c.slug: c.name for c in categories}
    available_tools = sum(1 for t in tools if compute_availability(t, capabilities)[1])
    favorite_tools = [
        serialize_tool(t, t.id, categories_by_slug.get(t.category_slug, t.category_slug), capabilities, favorites_set)
        for t in tools
        if t.id in favorites_set
    ]

    active_statuses = [s.value for s in ACTIVE_JOB_STATUSES]
    running = (
        await db.execute(
            select(func.count())
            .select_from(Job)
            .where(Job.user_id == user.id, Job.status.in_(active_statuses))
        )
    ).scalar_one()
    completed = (
        await db.execute(
            select(func.count())
            .select_from(Job)
            .where(Job.user_id == user.id, Job.status == JobStatus.COMPLETED.value)
        )
    ).scalar_one()
    failed = (
        await db.execute(
            select(func.count())
            .select_from(Job)
            .where(Job.user_id == user.id, Job.status == JobStatus.FAILED.value)
        )
    ).scalar_one()
    report_count = (
        await db.execute(select(func.count()).select_from(Report).where(Report.user_id == user.id))
    ).scalar_one()

    from app.services.job_service import BUNDLE

    recent_rows = (
        await db.execute(
            BUNDLE.where(Job.user_id == user.id).order_by(Job.created_at.desc()).limit(8)
        )
    ).all()
    recent = [job_to_summary(*row) for row in recent_rows]

    seven_days_ago = utcnow() - timedelta(days=6)
    all_recent_jobs = (
        await db.execute(select(Job).where(Job.user_id == user.id, Job.created_at >= seven_days_ago))
    ).scalars().all()
    buckets: dict[str, dict[str, int]] = {}
    for offset in range(6, -1, -1):
        day = (utcnow() - timedelta(days=offset)).date().isoformat()
        buckets[day] = {"completed": 0, "failed": 0, "total": 0}
    for job in all_recent_jobs:
        created = job.created_at if job.created_at.tzinfo else job.created_at.replace(tzinfo=timezone.utc)
        key = created.date().isoformat()
        if key not in buckets:
            continue
        buckets[key]["total"] += 1
        if job.status == JobStatus.COMPLETED.value:
            buckets[key]["completed"] += 1
        elif job.status == JobStatus.FAILED.value:
            buckets[key]["failed"] += 1
    activity_series = [ActivityPoint(date=key, **value) for key, value in buckets.items()]

    system = await build_system_status(db)
    max_active = int(await get_config(db, "max_concurrent_jobs_per_user", settings.max_concurrent_jobs_per_user))
    policy = {
        "target_policy": "lab-restricted",
        "authorized_targets": settings.authorized_target_list,
        "registration_enabled": bool(await get_config(db, "allow_registration", settings.allow_registration)),
        "max_concurrent_jobs": max_active,
        "terminal_enabled": bool(await get_config(db, "terminal_enabled", settings.terminal_enabled)),
        "execution_mode": settings.execution_mode,
    }
    return DashboardOverview(
        welcome_name=user.full_name.split(" ")[0] if user.full_name else "Operator",
        stats=DashboardStats(
            available_tools=available_tools,
            total_tools=len(tools),
            running_jobs=running,
            completed_jobs=completed,
            failed_jobs=failed,
            reports=report_count,
        ),
        recent_jobs=recent,
        favorite_tools=favorite_tools,
        categories=categories,
        activity_series=activity_series,
        system=system,
        policy=policy,
    )


async def recent_activity(db: AsyncSession, user: User, limit: int = 20) -> list[JobSummaryOut]:
    from app.services.job_service import BUNDLE, job_to_summary

    rows = (
        await db.execute(BUNDLE.where(Job.user_id == user.id).order_by(Job.created_at.desc()).limit(limit))
    ).all()
    return [job_to_summary(*row) for row in rows]
