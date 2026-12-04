from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.schemas.common import APIModel


class JobCreate(BaseModel):
    tool_id: str = Field(min_length=1, max_length=80)
    params: dict[str, Any] = Field(default_factory=dict)
    authorization_confirmed: bool = False
    authorization_reference: str | None = Field(default=None, max_length=255)

    @field_validator("authorization_reference")
    @classmethod
    def clean_reference(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = " ".join(value.split())
        return value[:255] or None


class FindingOut(APIModel):
    id: str | None = None
    title: str
    severity: str
    description: str = ""
    recommendation: str = ""
    evidence: str | None = None


class JobToolOut(APIModel):
    id: str
    name: str
    icon: str
    category: str


class JobUserOut(APIModel):
    id: str
    full_name: str
    email: str


class JobOut(APIModel):
    id: str
    tool_id: str
    tool: JobToolOut
    user: JobUserOut
    status: str
    target: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    profile: str | None = None
    authorization_confirmed: bool = False
    authorization_reference: str | None = None
    progress: int = 0
    cancel_requested: bool = False
    output_text: str | None = None
    output_truncated: bool = False
    error: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_ms: int | None = None
    summary: dict[str, Any] | None = None
    findings: list[FindingOut] = Field(default_factory=list)


class JobSummaryOut(APIModel):
    id: str
    tool_id: str
    tool_name: str
    tool_icon: str
    category: str
    status: str
    target: str | None = None
    progress: int = 0
    created_at: datetime
    finished_at: datetime | None = None
    duration_ms: int | None = None
    user_name: str
    user_id: str
    finding_count: int = 0


class JobLogOut(APIModel):
    sequence: int
    level: str
    message: str
    created_at: datetime


class JobListOut(BaseModel):
    items: list[JobSummaryOut]
    total: int
    page: int
    page_size: int
    pages: int


class JobLogListOut(BaseModel):
    items: list[JobLogOut]
    total: int


class JobCancelResponse(BaseModel):
    message: str
    job_id: str
    status: str


class JobCreateResponse(BaseModel):
    job: JobOut
    message: str


class ActivityItemOut(APIModel):
    id: str
    action: str
    tool_name: str | None = None
    status: str
    target: str | None = None
    created_at: datetime
    user_name: str | None = None
