from __future__ import annotations

from datetime import datetime

from app.schemas.common import APIModel


class UploadedFileOut(APIModel):
    id: str
    original_name: str
    content_type: str
    size_bytes: int
    sha256: str
    created_at: datetime
