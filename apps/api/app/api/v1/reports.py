from __future__ import annotations

import asyncio
import uuid
from pathlib import Path

from fastapi import APIRouter, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy import func, select

from app.api.deps import CurrentUser, DBSession
from app.core.config import settings
from app.core.constants import JobStatus, ReportFormat
from app.core.errors import ConflictError, NotFoundError, ValidationAppError
from app.core.rate_limit import rate_limiter
from app.models import Job, Report, Tool, User
from app.schemas.common import Message
from app.schemas.report import ReportCreate, ReportListOut, ReportOut
from app.services.audit import record_audit
from app.services.job_service import get_authorized_job
from app.services.report_service import build_report_data, generate_report_file, report_to_out

router = APIRouter(prefix="/reports", tags=["Reports"])

MEDIA_TYPES = {
    "pdf": "application/pdf",
    "json": "application/json",
    "csv": "text/csv",
    "html": "text/html",
}


@router.post("", response_model=ReportOut, status_code=201)
async def create_report(
    payload: ReportCreate,
    request: Request,
    user: CurrentUser,
    db: DBSession,
) -> ReportOut:
    await rate_limiter.check(f"report:{user.id}", limit=20, window_seconds=300)
    job, tool, owner, result = await get_authorized_job(db, payload.job_id, user)
    if job.status in {JobStatus.QUEUED.value, JobStatus.INITIALIZING.value, JobStatus.RUNNING.value}:
        raise ConflictError("Wait for the job to finish before generating a report")
    report_id = str(uuid.uuid4())
    data = build_report_data(job, tool, owner, result, payload.title)
    data["report_id"] = report_id
    try:
        content = await asyncio.to_thread(generate_report_file, data, payload.format.value)
    except Exception as exc:
        raise ValidationAppError("The report could not be generated from this job") from exc
    report_dir = Path(settings.report_dir).resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    file_name = f"{report_id}.{payload.format.value}"
    path = (report_dir / file_name).resolve()
    if not path.is_relative_to(report_dir):
        raise ValidationAppError("Invalid report path")
    await asyncio.to_thread(path.write_bytes, content)
    report = Report(
        id=report_id,
        job_id=job.id,
        user_id=user.id,
        title=payload.title,
        format=payload.format.value,
        file_name=file_name,
        file_size=len(content),
    )
    db.add(report)
    await record_audit(
        db,
        action="report.generated",
        request=request,
        user_id=user.id,
        resource_type="report",
        resource_id=report_id,
        metadata={"job_id": job.id, "format": payload.format.value, "size": len(content)},
    )
    await db.commit()
    return report_to_out(report, job, tool)


@router.get("", response_model=ReportListOut)
async def list_reports(
    user: CurrentUser,
    db: DBSession,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    all_users: bool = Query(False),
    search: str | None = Query(None, max_length=100),
    format: ReportFormat | None = Query(None),
) -> ReportListOut:
    conditions = []
    if not (all_users and user.role == "admin"):
        conditions.append(Report.user_id == user.id)
    if search:
        needle = f"%{search.strip()[:80]}%"
        conditions.append(Report.title.ilike(needle))
    if format is not None:
        conditions.append(Report.format == format.value)
    count_stmt = select(func.count()).select_from(Report)
    if conditions:
        count_stmt = count_stmt.where(*conditions)
    total = (await db.execute(count_stmt)).scalar_one()
    stmt = (
        select(Report, Job, Tool)
        .join(Job, Job.id == Report.job_id)
        .join(Tool, Tool.id == Job.tool_id)
        .order_by(Report.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    if conditions:
        stmt = stmt.where(*conditions)
    rows = (await db.execute(stmt)).all()
    pages = (total + page_size - 1) // page_size
    return ReportListOut(
        items=[report_to_out(report, job, tool) for report, job, tool in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


async def _get_report(db, report_id: str, user: User) -> tuple[Report, Job, Tool]:
    row = (
        await db.execute(
            select(Report, Job, Tool)
            .join(Job, Job.id == Report.job_id)
            .join(Tool, Tool.id == Job.tool_id)
            .where(Report.id == report_id)
        )
    ).first()
    if row is None:
        raise NotFoundError("Report not found")
    report, job, tool = row
    if report.user_id != user.id and user.role != "admin":
        raise NotFoundError("Report not found")
    return report, job, tool


@router.get("/{report_id}", response_model=ReportOut)
async def get_report(report_id: str, user: CurrentUser, db: DBSession) -> ReportOut:
    report, job, tool = await _get_report(db, report_id, user)
    return report_to_out(report, job, tool)


@router.get("/{report_id}/download")
async def download_report(
    report_id: str,
    request: Request,
    user: CurrentUser,
    db: DBSession,
):
    report, job, tool = await _get_report(db, report_id, user)
    report_dir = Path(settings.report_dir).resolve()
    path = (report_dir / report.file_name).resolve()
    if not path.is_relative_to(report_dir) or not path.exists():
        raise NotFoundError("Report file is no longer available")
    await record_audit(
        db,
        action="report.downloaded",
        request=request,
        user_id=user.id,
        resource_type="report",
        resource_id=report.id,
    )
    await db.commit()
    filename = f"sudodesk-{tool.id}-{job.id[:8]}.{report.format}"
    return FileResponse(
        path,
        media_type=MEDIA_TYPES.get(report.format, "application/octet-stream"),
        filename=filename,
    )


@router.delete("/{report_id}", response_model=Message)
async def delete_report(
    report_id: str,
    request: Request,
    user: CurrentUser,
    db: DBSession,
) -> Message:
    report, job, tool = await _get_report(db, report_id, user)
    report_dir = Path(settings.report_dir).resolve()
    path = (report_dir / report.file_name).resolve()
    if path.is_relative_to(report_dir):
        path.unlink(missing_ok=True)
    await record_audit(
        db,
        action="report.deleted",
        request=request,
        user_id=user.id,
        resource_type="report",
        resource_id=report.id,
    )
    await db.delete(report)
    await db.commit()
    return Message(message="Report deleted")
