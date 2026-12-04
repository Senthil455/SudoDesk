from __future__ import annotations

import asyncio
from datetime import timezone

from fastapi import APIRouter, Query, Request, WebSocket, WebSocketDisconnect
from sqlalchemy import select

from app.api.deps import CurrentUser, DBSession
from app.core.database import AsyncSessionLocal, utcnow
from app.core.errors import AppError
from app.core.security import hash_token
from app.models import AuthSession, Job, JobLog, User
from app.schemas.job import (
    JobCancelResponse,
    JobCreate,
    JobListOut,
    JobLogListOut,
    JobLogOut,
    JobOut,
)
from app.services.job_service import (
    cancel_job,
    create_job,
    get_authorized_job,
    get_logs,
    job_to_out,
    list_jobs,
)

router = APIRouter(prefix="/jobs", tags=["Jobs"])


@router.post("", response_model=JobOut, status_code=201)
async def create_job_endpoint(
    payload: JobCreate,
    request: Request,
    user: CurrentUser,
    db: DBSession,
) -> JobOut:
    return await create_job(db, user, payload, request)


@router.get("", response_model=JobListOut)
async def list_jobs_endpoint(
    user: CurrentUser,
    db: DBSession,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: str | None = Query(None, max_length=80),
    tool_id: str | None = Query(None, max_length=80),
    search: str | None = Query(None, max_length=100),
    all_users: bool = Query(False),
) -> JobListOut:
    items, total = await list_jobs(
        db,
        user,
        page=page,
        page_size=page_size,
        status_filter=status,
        tool_id=tool_id,
        search=search,
        all_users=all_users,
    )
    pages = (total + page_size - 1) // page_size
    return JobListOut(items=items, total=total, page=page, page_size=page_size, pages=pages)


@router.get("/{job_id}", response_model=JobOut)
async def get_job_endpoint(job_id: str, user: CurrentUser, db: DBSession) -> JobOut:
    bundle = await get_authorized_job(db, job_id, user)
    return job_to_out(*bundle)


@router.post("/{job_id}/cancel", response_model=JobCancelResponse)
async def cancel_job_endpoint(
    job_id: str,
    request: Request,
    user: CurrentUser,
    db: DBSession,
) -> JobCancelResponse:
    message, status = await cancel_job(db, job_id, user, request)
    return JobCancelResponse(message=message, job_id=job_id, status=status)


@router.get("/{job_id}/logs", response_model=JobLogListOut)
async def job_logs_endpoint(
    job_id: str,
    user: CurrentUser,
    db: DBSession,
    after: int = Query(0, ge=0),
) -> JobLogListOut:
    job, _, _, _ = await get_authorized_job(db, job_id, user)
    logs = await get_logs(db, job, after_sequence=after)
    return JobLogListOut(items=logs, total=len(logs))


async def _authenticate_ws(websocket: WebSocket):
    from app.core.config import settings

    origin = websocket.headers.get("origin")
    if origin:
        allowed = set(settings.origins)
        host = websocket.headers.get("host", "")
        same_host = bool(host and origin.split("://")[-1] == host)
        if origin not in allowed and not same_host:
            await websocket.close(code=4403, reason="Origin not allowed")
            return None, None
    token = websocket.cookies.get(settings.session_cookie_name)
    if not token:
        return None, None
    async with AsyncSessionLocal() as db:
        row = (
            await db.execute(
                select(AuthSession, User)
                .join(User, User.id == AuthSession.user_id)
                .where(AuthSession.token_hash == hash_token(token))
            )
        ).first()
        if row is None:
            return None, None
        session, user = row
        now = utcnow()
        expires = session.expires_at if session.expires_at.tzinfo else session.expires_at.replace(tzinfo=timezone.utc)
        if session.revoked_at is not None or expires <= now or not user.is_active:
            return None, None
        return user, session


@router.websocket("/{job_id}/ws")
async def job_websocket(websocket: WebSocket, job_id: str) -> None:
    user, session = await _authenticate_ws(websocket)
    if user is None:
        await websocket.close(code=4401, reason="Authentication required")
        return
    async with AsyncSessionLocal() as db:
        job = await db.get(Job, job_id)
        if job is None or (job.user_id != user.id and user.role != "admin"):
            await websocket.close(code=4404, reason="Job not found")
            return
    await websocket.accept()
    after = 0
    last_state: tuple | None = None
    try:
        for _ in range(1800):
            async with AsyncSessionLocal() as db:
                from app.services.job_service import get_job_bundle

                bundle = await get_job_bundle(db, job_id)
                if bundle is None:
                    await websocket.send_json({"type": "error", "message": "Job no longer exists"})
                    break
                job, tool, owner, result = bundle
                if job.user_id != user.id and user.role != "admin":
                    await websocket.close(code=4403)
                    return
                logs = (
                    await db.execute(
                        select(JobLog)
                        .where(JobLog.job_id == job_id, JobLog.sequence > after)
                        .order_by(JobLog.sequence)
                        .limit(200)
                    )
                ).scalars().all()
                if logs:
                    after = max(log.sequence for log in logs)
                state = (job.status, job.progress, job.cancel_requested, after)
                if state != last_state or logs:
                    await websocket.send_json(
                        {
                            "type": "update",
                            "job": job_to_out(job, tool, owner, result).model_dump(mode="json"),
                            "logs": [JobLogOut.model_validate(log).model_dump(mode="json") for log in logs],
                        }
                    )
                    last_state = state
                if job.status in {"completed", "failed", "cancelled"}:
                    await websocket.send_json({"type": "closed", "status": job.status})
                    break
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        return
    except Exception:
        try:
            await websocket.close(code=1011)
        except RuntimeError:
            pass
        return
    try:
        await websocket.close()
    except RuntimeError:
        pass
