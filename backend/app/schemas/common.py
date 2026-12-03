from __future__ import annotations

from datetime import datetime
from typing import Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class APIModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Pagination(BaseModel):
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)
    total: int
    pages: int


class Paginated(APIModel, Generic[T]):
    items: list[T]
    pagination: Pagination


class Message(APIModel):
    message: str


class TimestampOut(APIModel):
    created_at: datetime
