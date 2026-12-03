from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import Request
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.constants import ACTIVE_JOB_STATUSES, JobStatus
from app.core.database import utcnow
from app.core.errors import AppError, ConflictError, ForbiddenError, NotFoundError, ValidationAppError
from app.core.rate_limit import rate_limiter
from app.execution.runner import dispatch_job, run_job_inline
from app.models import Job, JobLog, ScanResult, Tool, UploadedFile, User
from app.schemas.job import (
    FindingOut,
    JobCreate,
    JobLogOut,
    JobOut,
    JobSummaryOut,
    JobToolOut,
    JobUserOut,
)
from app.services.audit import client_ip, record_audit
from app.services.config_service import extra_authorized_targets, get_config
from app.services.target_policy import assert_target_allowed, evaluate_target
from app.services.tool_service import (
    clamp_finding,
    normalize_and_validate,
    public_params,
    validate_tool_for_job,
)
from app.tools.registry import get_tool
from app.tools.validation import job_target

BUNDLE = (
    select(Job, Tool, User, ScanResult)
    .join(Tool, Tool.id == Job.tool_id)
    .join(User, User.id == Job.user_id)
    .outerjoin(ScanResult, ScanResult.job_id == Job.id)
)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def job_to_out(job: Job, tool: Tool, user: User, result: ScanResult | None) -> JobOut:
    findings = [FindingOut(**clamp_finding(item)) for item in (result.findings if result else [])]
    return JobOut(
        id=job.id,
        tool_id=job.tool_id,
        tool=JobToolOut(id=tool.id, name=tool.name, icon=tool.icon, category=tool.category_slug),
        user=JobUserOut(id=user.id, full_name=user.full_name, email=user.email),
        status=job.status,
        target=job.target,
        params=public_params(job.params or {}),
        profile=job.profile,
        authorization_confirmed=job.authorization_confirmed,
        authorization_reference=job.authorization_reference,
        progress=job.progress,
        cancel_requested=job.cancel_requested,
        output_text=job.output_text,
        output_truncated=job.output_truncated,
        error=job.error,
        created_at=job.created_at,
        started_at=job.started_at,
        finished_at=job.finished_at,
        duration_ms=job.duration_ms,
        summary=result.summary if result else None,
        findings=findings,
    )


def job_to_summary(job: Job, tool: Tool, user: User, result: ScanResult | None) -> JobSummaryOut:
    return JobSummaryOut(
        id=job.id,
        tool_id=job.tool_id,
        tool_name=tool.name,
        tool_icon=tool.icon,
        category=tool.category_slug,
        status=job.status,
        target=job.target,
        progress=job.progress,
        created_at=job.created_at,
        finished_at=job.finished_at,
        duration_ms=job.duration_ms,
        user_name=user.full_name,
        user_id=user.id,
        finding_count=len(result.findings) if result else 0,
    )


async def get_job_bundle(db: AsyncSession, job_id: str) -> tuple[Job, Tool, User, ScanResult | None] | None:
    row = (await db.execute(BUNDLE.where(Job.id == job_id))).first()
    return tuple(row) if row else None


async def get_authorized_job(
    db: AsyncSession, job_id: str, user: User
) -> tuple[Job, Tool, User, ScanResult | None]:
    bundle = await get_job_bundle(db, job_id)
    if bundle is None:
        raise NotFoundError("Job not found")
    job, tool, owner, result = bundle
    if job.user_id != user.id and user.role != "admin":
        raise NotFoundError("Job not found")
    return job, tool, owner, result


async def list_jobs(
    db: AsyncSession,
    user: User,
    *,
    page: int = 1,
    page_size: int = 20,
    status_filter: str | None = None,
    tool_id: str | None = None,
    search: str | None = None,
    all_users: bool = False,
) -> tuple[list[JobSummaryOut], int]:
    conditions = []
    if not (all_users and user.role == "admin"):
        conditions.append(Job.user_id == user.id)
    if status_filter:
        statuses = [s.strip() for s in status_filter.split(",") if s.strip()]
        if "active" in statuses:
            statuses.remove("active")
            statuses.extend([s.value for s in ACTIVE_JOB_STATUSES])
        valid = {s.value for s in JobStatus}
        statuses = [s for s in statuses if s in valid]
        if statuses:
            conditions.append(Job.status.in_(statuses))
    if tool_id:
        conditions.append(Job.tool_id == tool_id)
    if search:
        needle = f"%{search.strip()[:100]}%"
        conditions.append(
            or_(
                Job.id.ilike(needle),
                Job.target.ilike(needle),
                Tool.name.ilike(needle),
                User.full_name.ilike(needle),
            )
        )
    count_stmt = (
        select(func.count())
        .select_from(Job)
        .join(Tool, Tool.id == Job.tool_id)
        .join(User, User.id == Job.user_id)
    )
    if conditions:
        count_stmt = count_stmt.where(*conditions)
    total = (await db.execute(count_stmt)).scalar_one()
    stmt = BUNDLE
    if conditions:
        stmt = stmt.where(*conditions)
    stmt = stmt.order_by(Job.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    rows = (await db.execute(stmt)).all()
    return [job_to_summary(*row) for row in rows], total


async def create_job(
    db: AsyncSession,
    user: User,
    payload: JobCreate,
    request: Request,
) -> JobOut:
    await rate_limiter.check(f"job-create:{user.id}", limit=30, window_seconds=60)
    tool_row, _, _ = await validate_tool_for_job(db, payload.tool_id)
    definition = get_tool(payload.tool_id)
    if definition is None:
        raise ValidationAppError("Unknown tool")
    if definition.requires_authorization and not payload.authorization_confirmed:
        raise ValidationAppError(
            "Confirm that you own or are explicitly authorized to assess the target before running this tool"
        )
    params = await normalize_and_validate(db, definition, payload.params)
    if definition.requires_file:
        file_row = await db.get(UploadedFile, params.get("file_id"))
        if file_row is None or file_row.user_id != user.id:
            raise ValidationAppError("The selected upload was not found or belongs to another account")
        if params.get("_owner_user_id") != user.id:
            raise ValidationAppError("The selected upload belongs to another account")
    target = job_target(definition, params)
    if definition.requires_file:
        target = params.get("_original_name") or target
    extra_targets = await extra_authorized_targets(db)
    decision = await evaluate_target(definition, target, extra_targets)
    if not decision.allowed:
        raise ValidationAppError(decision.reason)

    max_active = int(
        await get_config(db, "max_concurrent_jobs_per_user", settings.max_concurrent_jobs_per_user)
    )
    active_count = (
        await db.execute(
            select(func.count())
            .select_from(Job)
            .where(
                Job.user_id == user.id,
                Job.status.in_([s.value for s in ACTIVE_JOB_STATUSES]),
            )
        )
    ).scalar_one()
    if active_count >= max_active:
        raise ConflictError(
            f"You already have {active_count} active job(s). Wait for one to finish or cancel it."
        )

    job_id = str(uuid.uuid4())
    job = Job(
        id=job_id,
        user_id=user.id,
        tool_id=definition.id,
        status=JobStatus.QUEUED.value,
        target=target,
        params=public_params(params),
        profile=params.get("profile") if "profile" in params else None,
        authorization_confirmed=bool(payload.authorization_confirmed),
        authorization_reference=payload.authorization_reference,
        progress=0,
    )
    db.add(job)
    db.add(
        JobLog(
            job_id=job_id,
            sequence=1,
            level="info",
            message=f"Job queued on isolated worker for {definition.name}",
        )
    )
    await record_audit(
        db,
        action="job.created",
        request=request,
        user_id=user.id,
        resource_type="job",
        resource_id=job_id,
        metadata={
            "tool_id": definition.id,
            "target": target,
            "authorized": bool(payload.authorization_confirmed),
            "ip": client_ip(request),
        },
    )
    await db.commit()

    if settings.execution_mode == "inline":
        await run_job_inline(job_id)
    else:
        task_id = dispatch_job(job_id)
        if task_id:
            job = await db.get(Job, job_id)
            if job is not None:
                job.celery_task_id = task_id
                await db.commit()

    # Inline execution and a fast local/Celery worker may have changed the row
    # in another session. Drop cached state before serialising the response.
    db.expire_all()
    bundle = await get_job_bundle(db, job_id)
    if bundle is None:
        raise AppError(500, "job_load_failed", "Job was created but could not be loaded")
    return job_to_out(*bundle)


async def cancel_job(db: AsyncSession, job_id: str, user: User, request: Request) -> tuple[str, str]:
    job, tool, _, _ = await get_authorized_job(db, job_id, user)
    if job.status in {
        JobStatus.COMPLETED.value,
        JobStatus.FAILED.value,
        JobStatus.CANCELLED.value,
    }:
        raise ConflictError("This job has already finished")
    now = utcnow()
    if job.status == JobStatus.QUEUED.value:
        job.status = JobStatus.CANCELLED.value
        job.cancel_requested = True
        job.finished_at = now
        job.duration_ms = 0
        message = "Job cancelled before execution started"
    else:
        job.cancel_requested = True
        message = "Cancellation requested. The worker will stop the process safely."
    next_sequence = (
        await db.execute(select(func.max(JobLog.sequence)).where(JobLog.job_id == job.id))
    ).scalar() or 0
    db.add(JobLog(job_id=job.id, sequence=next_sequence + 1, level="warning", message=message))
    await record_audit(
        db,
        action="job.cancel_requested",
        request=request,
        user_id=user.id,
        resource_type="job",
        resource_id=job.id,
        metadata={"tool_id": tool.id, "status": job.status},
    )
    await db.commit()
    return message, job.status


async def get_logs(
    db: AsyncSession, job: Job, after_sequence: int = 0, limit: int = 500
) -> list[JobLogOut]:
    rows = (
        await db.execute(
            select(JobLog)
            .where(JobLog.job_id == job.id, JobLog.sequence > after_sequence)
            .order_by(JobLog.sequence)
            .limit(min(limit, 1000))
        )
    ).scalars().all()
    return [JobLogOut.model_validate(row) for row in rows]


async def check_job_access(db: AsyncSession, job_id: str, user: User) -> Job:
    row = await db.get(Job, job_id)
    if row is None or (row.user_id != user.id and user.role != "admin"):
        raise NotFoundError("Job not found")
    return row
