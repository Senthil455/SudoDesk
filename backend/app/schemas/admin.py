from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.auth import UserOut
from app.schemas.common import APIModel


class AdminUserOut(UserOut):
    job_count: int = 0
    report_count: int = 0


class UserUpdateRequest(BaseModel):
    role: str | None = Field(default=None, pattern="^(admin|user)$")
    is_active: bool | None = None
    full_name: str | None = Field(default=None, min_length=2, max_length=120)


class UserListOut(BaseModel):
    items: list[AdminUserOut]
    total: int
    page: int
    page_size: int
    pages: int


class AuditLogOut(APIModel):
    id: int
    action: str
    resource_type: str | None = None
    resource_id: str | None = None
    status: str
    ip_address: str | None = None
    user_agent: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    user_email: str | None = None
    user_name: str | None = None


class AuditListOut(BaseModel):
    items: list[AuditLogOut]
    total: int
    page: int
    page_size: int
    pages: int


class AdminStatsOut(BaseModel):
    users_total: int
    users_active: int
    admins: int
    jobs_total: int
    jobs_running: int
    jobs_failed: int
    reports_total: int
    tools_enabled: int
    tools_available: int
    active_terminal_sessions: int


class ServiceStatusOut(BaseModel):
    name: str
    status: str
    detail: str = ""
    last_seen: datetime | None = None
    latency_ms: int | None = None


class ResourceUsageOut(BaseModel):
    cpu_percent: float
    memory_percent: float
    memory_used_mb: float
    memory_total_mb: float
    disk_percent: float
    disk_used_gb: float
    disk_total_gb: float
    process_count: int
    uptime_seconds: int
    load_average: list[float]


class AdminSystemOut(BaseModel):
    environment: str
    version: str
    services: list[ServiceStatusOut]
    resources: ResourceUsageOut
    tools: list[dict[str, Any]]
    worker_capabilities: list[str] = Field(default_factory=list)
    active_jobs: int
    active_terminal_sessions: int
    checked_at: datetime


class SystemConfigOut(APIModel):
    key: str
    value: Any
    description: str = ""
    updated_at: datetime


class ConfigUpdateRequest(BaseModel):
    value: Any


class AdminJobOut(APIModel):
    id: str
    tool_id: str
    tool_name: str
    user_name: str
    user_email: str
    status: str
    target: str | None = None
    created_at: datetime
    duration_ms: int | None = None
