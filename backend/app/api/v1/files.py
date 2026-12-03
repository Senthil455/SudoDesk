from __future__ import annotations

import asyncio
import hashlib
import re
import uuid
from pathlib import Path

from fastapi import APIRouter, File, Request, UploadFile
from sqlalchemy import func, select

from app.api.deps import CurrentUser, DBSession
from app.core.config import settings
from app.core.errors import ConflictError, NotFoundError, ValidationAppError
from app.core.rate_limit import rate_limiter
from app.models import UploadedFile
from app.schemas.common import Message
from app.schemas.file import UploadedFileOut
from app.services.audit import record_audit

router = APIRouter(prefix="/files", tags=["Files"])

_BAD_EXTENSIONS = {
    "php",
    "phtml",
    "php5",
    "jsp",
    "jspx",
    "asp",
    "aspx",
    "cgi",
    "pl",
    "py",
    "rb",
    "sh",
    "bash",
    "bat",
    "cmd",
    "ps1",
}


def safe_filename(raw: str) -> tuple[str, str]:
    name = raw.replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()[:200] or "sample.bin"
    suffix = Path(name).suffix.lower().lstrip(".")
    if not re.fullmatch(r"[a-z0-9]{1,10}", suffix or ""):
        suffix = "bin"
    if suffix in _BAD_EXTENSIONS:
        suffix = "sample"
    return name, suffix


@router.post("", response_model=UploadedFileOut, status_code=201)
async def upload_file(
    request: Request,
    user: CurrentUser,
    db: DBSession,
    file: UploadFile = File(...),
) -> UploadedFileOut:
    await rate_limiter.check(f"upload:{user.id}", limit=20, window_seconds=300)
    from app.services.config_service import get_config

    max_mb = int(await get_config(db, "max_upload_mb", settings.max_upload_mb))
    max_bytes = max(1, min(max_mb, 100)) * 1024 * 1024
    count, total_size = (
        await db.execute(
            select(func.count(), func.coalesce(func.sum(UploadedFile.size_bytes), 0)).where(
                UploadedFile.user_id == user.id
            )
        )
    ).one()
    if count >= 100 or total_size >= 500 * 1024 * 1024:
        raise ConflictError("Upload quota reached. Delete old uploaded files before adding more.")

    if not file.filename:
        raise ValidationAppError("A file name is required")
    original_name, suffix = safe_filename(file.filename)
    stored_id = str(uuid.uuid4())
    stored_name = f"{stored_id}.{suffix}"
    upload_root = Path(settings.upload_dir).resolve()
    upload_root.mkdir(parents=True, exist_ok=True)
    destination = (upload_root / stored_name).resolve()
    if not destination.is_relative_to(upload_root):
        raise ValidationAppError("Invalid file name")
    temp_path = destination.with_suffix(destination.suffix + ".part")

    digest = hashlib.sha256()
    size = 0
    try:
        with temp_path.open("wb") as handle:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > max_bytes:
                    raise ValidationAppError(f"File exceeds the {max_mb} MB upload limit")
                digest.update(chunk)
                await asyncio.to_thread(handle.write, chunk)
            await asyncio.to_thread(handle.flush)
        if size == 0:
            raise ValidationAppError("Empty files are not accepted")
        temp_path.replace(destination)
    except Exception:
        temp_path.unlink(missing_ok=True)
        destination.unlink(missing_ok=True)
        raise
    finally:
        await file.close()

    row = UploadedFile(
        id=stored_id,
        user_id=user.id,
        original_name=original_name,
        stored_name=stored_name,
        content_type=(file.content_type or "application/octet-stream")[:120],
        size_bytes=size,
        sha256=digest.hexdigest(),
    )
    db.add(row)
    await record_audit(
        db,
        action="file.uploaded",
        request=request,
        user_id=user.id,
        resource_type="file",
        resource_id=row.id,
        metadata={"size_bytes": size, "sha256": row.sha256, "name": original_name},
    )
    await db.commit()
    return UploadedFileOut.model_validate(row)


@router.get("", response_model=list[UploadedFileOut])
async def list_files(user: CurrentUser, db: DBSession) -> list[UploadedFileOut]:
    rows = (
        await db.execute(
            select(UploadedFile)
            .where(UploadedFile.user_id == user.id)
            .order_by(UploadedFile.created_at.desc())
            .limit(100)
        )
    ).scalars().all()
    return [UploadedFileOut.model_validate(row) for row in rows]


@router.delete("/{file_id}", response_model=Message)
async def delete_file(
    file_id: str,
    request: Request,
    user: CurrentUser,
    db: DBSession,
) -> Message:
    row = await db.get(UploadedFile, file_id)
    if row is None or row.user_id != user.id:
        raise NotFoundError("File not found")
    upload_root = Path(settings.upload_dir).resolve()
    target = (upload_root / row.stored_name).resolve()
    if target.is_relative_to(upload_root):
        target.unlink(missing_ok=True)
    await record_audit(
        db,
        action="file.deleted",
        request=request,
        user_id=user.id,
        resource_type="file",
        resource_id=row.id,
    )
    await db.delete(row)
    await db.commit()
    return Message(message="File deleted")
