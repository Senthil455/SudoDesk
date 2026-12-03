from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter

from app.api.deps import CurrentUser, DBSession
from app.core.config import settings
from app.core.database import check_database, utcnow
from app.schemas.dashboard import (
    DashboardOverview,
    HealthResponse,
    SystemStatusOut,
)
from app.schemas.job import JobSummaryOut
from app.services.dashboard_service import build_dashboard, build_system_status, recent_activity
from app.services.health_service import probe_redis, worker_capabilities

router = APIRouter(tags=["Dashboard"])


@router.get("/dashboard/overview", response_model=DashboardOverview)
async def dashboard_overview(user: CurrentUser, db: DBSession) -> DashboardOverview:
    return await build_dashboard(db, user)


@router.get("/dashboard/activity", response_model=list[JobSummaryOut])
async def dashboard_activity(user: CurrentUser, db: DBSession) -> list[JobSummaryOut]:
    return await recent_activity(db, user, limit=20)


@router.get("/dashboard/system-status", response_model=SystemStatusOut)
async def dashboard_system_status(user: CurrentUser, db: DBSession) -> SystemStatusOut:
    return await build_system_status(db)


@router.get("/system/health", response_model=SystemStatusOut)
async def system_health(user: CurrentUser, db: DBSession) -> SystemStatusOut:
    return await build_system_status(db)


async def root_health() -> HealthResponse:
    db_ok = await check_database()
    redis_ok, _, _ = await probe_redis()
    from app.core.database import AsyncSessionLocal

    worker_status = "unknown"
    try:
        async with AsyncSessionLocal() as db:
            worker_ok, _, _ = await worker_capabilities(db)
            worker_status = "online" if worker_ok else "offline"
            await db.commit()
    except Exception:
        worker_status = "offline"
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        version=settings.version,
        environment=settings.environment,
        database=db_ok,
        redis=redis_ok,
        worker=worker_status,
        timestamp=utcnow(),
    )
