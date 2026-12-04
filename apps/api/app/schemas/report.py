from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field, field_validator

from app.core.constants import ReportFormat
from app.schemas.common import APIModel


class ReportCreate(BaseModel):
    job_id: str = Field(min_length=36, max_length=36)
    title: str = Field(min_length=3, max_length=200)
    format: ReportFormat

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("Title is required")
        return value


class ReportOut(APIModel):
    id: str
    job_id: str
    title: str
    format: str
    file_name: str
    file_size: int
    created_at: datetime
    tool_name: str | None = None
    tool_id: str | None = None
    target: str | None = None
    download_url: str


class ReportListOut(BaseModel):
    items: list[ReportOut]
    total: int
    page: int
    page_size: int
    pages: int
