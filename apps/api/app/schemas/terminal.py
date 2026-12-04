from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class TerminalCreateRequest(BaseModel):
    name: str = Field(default="Terminal", min_length=1, max_length=80)


class TerminalSessionOut(BaseModel):
    id: str
    name: str
    status: str
    mode: str
    created_at: datetime
    last_active_at: datetime
    expires_at: datetime
    ws_url: str


class TerminalSessionListOut(BaseModel):
    items: list[TerminalSessionOut]
    total: int
