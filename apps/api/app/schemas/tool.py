from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.common import APIModel


class ParamOptionOut(APIModel):
    value: str
    label: str
    description: str = ""


class ParamOut(APIModel):
    name: str
    label: str
    type: str
    required: bool
    placeholder: str = ""
    help: str = ""
    options: list[ParamOptionOut] = Field(default_factory=list)
    default: Any = None
    min: int | None = None
    max: int | None = None
    max_length: int = 500


class ProfileOut(APIModel):
    id: str
    name: str
    description: str
    risk: str


class ToolOut(APIModel):
    id: str
    name: str
    description: str
    category: str
    category_name: str
    icon: str
    version: str
    runtime: str
    enabled: bool
    available: bool
    availability_reason: str
    status: str  # available | unavailable | disabled | planned
    favorite: bool = False
    requires_authorization: bool = False
    requires_file: bool = False
    requires_network: bool = False
    danger_level: str
    tags: list[str] = Field(default_factory=list)
    launch_route: str | None = None
    supports_jobs: bool = True
    output_format: str = "text"
    docs_markdown: str = ""
    notes: str = ""
    network_policy: str = "none"
    parameters: list[ParamOut] = Field(default_factory=list)
    profiles: list[ProfileOut] = Field(default_factory=list)


class ToolCategoryOut(APIModel):
    slug: str
    name: str
    description: str
    icon: str
    tool_count: int = 0
    available_count: int = 0


class ToolStatusOut(APIModel):
    id: str
    status: str
    available: bool
    reason: str
    checked_at: datetime


class ToolAdminOut(ToolOut):
    created_at: datetime
    updated_at: datetime


class ToolUpdateRequest(BaseModel):
    enabled: bool | None = None
    notes: str | None = Field(default=None, max_length=2000)


class FavoriteOut(APIModel):
    tool_id: str
    created_at: datetime


class FavoriteCreate(BaseModel):
    tool_id: str = Field(min_length=1, max_length=80)
