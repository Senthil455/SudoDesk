from __future__ import annotations

import asyncio
import logging
import shutil
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.constants import JobStatus
from app.core.database import AsyncSessionLocal, utcnow
from app.execution.context import ExecutionContext, ToolCancelled, ToolExecutionError, ToolTimeout
from app.execution.native import resolve_executor
from app.models import Job, JobLog, ScanResult, ServiceHeartbeat, Tool, UploadedFile
from app.services.config_service import extra_authorized_targets, get_config
from app.services.health_service import probe_binary_capabilities
from app.services.target_policy import assert_target_allowed
from app.services.tool_service import clamp_finding
from app.tools.registry import get_tool

logger = logging.getLogger("sudodesk.execution")

_local_tasks: set[asyncio.Task] = set()


async def _is_cancel_requested(job_id: str) -> bool:
    async with AsyncSessionLocal() as session:
        row = (
            await session.execute(select(Job.cancel_requested, Job.status).where(Job.id == job_id))
        ).first()
        if row is None:
            return True
        return bool(row.cancel_requested or row.status == JobStatus.CANCELLED.value)


async def _mark_failed(db: AsyncSession, job: Job, message: str, output: str | None = None) -> None:
    job.status = JobStatus.FAILED.value
    job.finished_at = utcnow()
    job.error = message[:4000]
    if output is not None:
        job.output_text = output
    if job.started_at:
        started = job.started_at if job.started_at.tzinfo else job.started_at.replace(tzinfo=timezone.utc)
        job.duration_ms = int((utcnow() - started).total_seconds() * 1000)
    await db.commit()


async def execute_job(job_id: str) -> None:
    """Execute a job in this process. Safe to call from Celery or a local task."""
    started_perf = time.monotonic()
    async with AsyncSessionLocal() as db:
        job = await db.get(Job, job_id)
        if job is None:
            logger.warning("job %s disappeared before execution", job_id)
            return
        if job.status in {
            JobStatus.COMPLETED.value,
            JobStatus.FAILED.value,
            JobStatus.CANCELLED.value,
        }:
            return
        if job.cancel_requested:
            job.status = JobStatus.CANCELLED.value
            job.finished_at = utcnow()
            job.duration_ms = 0
            await db.commit()
            return

        tool_row = await db.get(Tool, job.tool_id)
        definition = get_tool(job.tool_id)
        file_row: UploadedFile | None = None
        file_path: Path | None = None
        temp_dir: str | None = None
        ctx: ExecutionContext | None = None
        sequence = 0

        async def log(level: str, message: str) -> None:
            nonlocal sequence
            sequence += 1
            db.add(
                JobLog(
                    job_id=job.id,
                    sequence=sequence,
                    level=level if level in {"debug", "info", "warning", "error"} else "info",
                    message=message[:4000],
                )
            )
            await db.commit()

        try:
            # Continue numbering after the queued log written during creation.
            sequence = int(
                (
                    await db.execute(select(func.max(JobLog.sequence)).where(JobLog.job_id == job.id))
                ).scalar()
                or 0
            )
            await log("info", "Execution request accepted by the isolated worker")
            job.status = JobStatus.INITIALIZING.value
            job.started_at = utcnow()
            job.progress = 5
            await db.commit()

            if tool_row is None or definition is None:
                raise ToolExecutionError("The tool registry entry no longer exists")
            if not tool_row.enabled:
                raise ToolExecutionError("This tool was disabled by an administrator")
            if definition.runtime == "planned":
                raise ToolExecutionError("This integration is not available in the current release")
            if definition.runtime == "binary":
                if not definition.binary or not shutil.which(definition.binary):
                    raise ToolExecutionError(
                        f"The '{definition.binary or job.tool_id}' binary is not installed in the execution worker"
                    )

            if definition.requires_file:
                file_id = job.params.get("file_id")
                file_row = await db.get(UploadedFile, file_id) if file_id else None
                if file_row is None or file_row.user_id != job.user_id:
                    raise ToolExecutionError("The uploaded file is unavailable or belongs to another account")
                upload_root = Path(settings.upload_dir).resolve()
                candidate = (upload_root / file_row.stored_name).resolve()
                if not candidate.is_relative_to(upload_root) or not candidate.exists():
                    raise ToolExecutionError("The uploaded file could not be opened safely")
                file_path = candidate
                await log("info", f"Evidence file validated ({file_row.size_bytes} bytes, SHA-256 {file_row.sha256[:16]}…)")

            extra_targets = await extra_authorized_targets(db)
            await assert_target_allowed(definition, job.target, extra_targets)
            await log("info", "Target authorization policy satisfied")

            jobs_tmp_root = Path(settings.data_dir) / "jobs"
            jobs_tmp_root.mkdir(parents=True, exist_ok=True)
            temp_dir = tempfile.mkdtemp(prefix=f"job-{job.id[:8]}-", dir=str(jobs_tmp_root))
            timeout_seconds = int(
                await get_config(db, "job_default_timeout_seconds", settings.job_default_timeout_seconds)
            )
            if definition.timeout_seconds:
                timeout_seconds = min(timeout_seconds, definition.timeout_seconds)

            job.status = JobStatus.RUNNING.value
            job.progress = 15
            await db.commit()
            await log("info", "Execution sandbox initialised with timeout and output limits")

            ctx = ExecutionContext(
                job_id=job.id,
                tool=definition,
                params={k: v for k, v in job.params.items() if not k.startswith("_")},
                target=job.target,
                user_id=job.user_id,
                workdir=Path(temp_dir),
                file_path=file_path,
                extra_authorized_targets=extra_targets,
                timeout_seconds=timeout_seconds,
                log_callback=log,
                cancel_check=lambda: _is_cancel_requested(job.id),
            )
            result = await resolve_executor(definition.executor)(ctx)

            if await _is_cancel_requested(job.id):
                job.status = JobStatus.CANCELLED.value
                job.output_text = ctx.output.text
                job.output_truncated = ctx.output.truncated
                job.progress = 100
                job.finished_at = utcnow()
                job.duration_ms = int((time.monotonic() - started_perf) * 1000)
                await db.commit()
                await log("warning", "Job cancelled after tool execution")
                return

            findings = [clamp_finding(item) for item in result.findings][:200]
            for index, item in enumerate(findings, start=1):
                item["id"] = str(uuid.uuid4())[:8]
                if not item.get("title"):
                    item["title"] = f"Finding {index}"
            scan_result = ScanResult(
                id=str(uuid.uuid4()),
                job_id=job.id,
                summary=result.summary or {},
                findings=findings,
                metadata_json=result.metadata or {},
            )
            db.add(scan_result)
            job.status = JobStatus.COMPLETED.value
            job.progress = 100
            job.output_text = ctx.output.text
            job.output_truncated = ctx.output.truncated
            job.finished_at = utcnow()
            job.duration_ms = int((time.monotonic() - started_perf) * 1000)
            await db.commit()
            await log(
                "info",
                f"Execution completed in {job.duration_ms} ms with {len(findings)} finding(s)",
            )
        except ToolCancelled:
            job.status = JobStatus.CANCELLED.value
            job.progress = 100
            job.finished_at = utcnow()
            job.duration_ms = int((time.monotonic() - started_perf) * 1000)
            if ctx:
                job.output_text = ctx.output.text
                job.output_truncated = ctx.output.truncated
            await db.commit()
            await log("warning", "Execution stopped at the user's request")
        except (ToolExecutionError, ToolTimeout) as exc:
            if ctx:
                job.output_text = ctx.output.text
                job.output_truncated = ctx.output.truncated
            await _mark_failed(db, job, str(exc) or "Tool execution failed", job.output_text)
            await log("error", str(exc) or "Tool execution failed")
        except Exception:
            logger.exception("unexpected execution failure for job %s", job_id)
            if ctx:
                job.output_text = ctx.output.text
                job.output_truncated = ctx.output.truncated
            await _mark_failed(
                db,
                job,
                "The execution worker encountered an unexpected error. Check server logs for details.",
                job.output_text,
            )
            await log("error", "Unexpected worker error; details were recorded server-side")
        finally:
            if temp_dir:
                shutil.rmtree(temp_dir, ignore_errors=True)
            try:
                heartbeat = await db.get(ServiceHeartbeat, "worker")
                if heartbeat is not None and settings.execution_mode in {"local", "inline"}:
                    heartbeat.last_seen = utcnow()
                    heartbeat.metadata_json = {
                        "mode": "local",
                        "capabilities": probe_binary_capabilities(),
                    }
                    await db.commit()
            except Exception:
                await db.rollback()


def dispatch_job(job_id: str) -> str | None:
    """Queue a job according to the configured execution mode."""
    if settings.execution_mode == "inline":
        return None
    if settings.execution_mode == "celery":
        from app.workers.celery_app import celery_app

        async_result = celery_app.send_task("sudodesk.execute_job", args=[job_id])
        return async_result.id
    task = asyncio.create_task(execute_job(job_id), name=f"sudodesk-job-{job_id}")
    _local_tasks.add(task)
    task.add_done_callback(_local_tasks.discard)
    return None


async def run_job_inline(job_id: str) -> None:
    await execute_job(job_id)
