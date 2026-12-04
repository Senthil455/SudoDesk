from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.job import JobSummaryOut
from app.schemas.tool import ToolCategoryOut, ToolOut


class DashboardStats(BaseModel):
    available_tools: int
    total_tools: int
    running_jobs: int
    completed_jobs: int
    failed_jobs: int
    reports: int
    unread_notifications: int = 0


class ActivityPoint(BaseModel):
    date: str
    completed: int
    failed: int
    total: int


class HealthService(BaseModel):
    name: str
    status: str  # healthy | degraded | unavailable | unknown
    latency_ms: int | None = None
    detail: str = ""
    last_seen: datetime | None = None


class SystemStatusOut(BaseModel):
    status: str
    version: str
    environment: str
    uptime_seconds: int
    database: HealthService
    redis: HealthService
    worker: HealthService
    terminal: HealthService
    tools: dict[str, int]
    checked_at: datetime


class DashboardOverview(BaseModel):
    welcome_name: str
    stats: DashboardStats
    recent_jobs: list[JobSummaryOut]
    favorite_tools: list[ToolOut]
    categories: list[ToolCategoryOut]
    activity_series: list[ActivityPoint]
    system: SystemStatusOut
    policy: dict[str, Any]


class HealthResponse(BaseModel):
    status: str
    version: str
    environment: str
    database: bool
    redis: bool
    worker: str
    timestamp: datetime
