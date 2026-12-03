"""Celery worker entrypoint.

Run:
    celery -A app.workers.celery_app.celery_app worker --loglevel=INFO --concurrency=2
    celery -A app.workers.celery_app.celery_app beat --loglevel=INFO
"""

from __future__ import annotations

import asyncio
import logging

from celery import Celery
from celery.schedules import schedule

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.execution.runner import execute_job
from app.services.health_service import probe_binary_capabilities, upsert_heartbeat
from app.core.database import utcnow

logger = logging.getLogger("sudodesk.worker")

celery_app = Celery(
    "sudodesk",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)
celery_app.conf.update(
    timezone="UTC",
    enable_utc=True,
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=100,
    task_soft_time_limit=2100,
    task_time_limit=2160,
    broker_connection_retry_on_startup=True,
    result_expires=3600,
    beat_schedule={
        "worker-heartbeat": {
            "task": "sudodesk.heartbeat",
            "schedule": schedule(run_every=20.0),
        }
    },
)


@celery_app.task(name="sudodesk.execute_job", bind=True, max_retries=0)
def execute_job_task(self, job_id: str) -> str:
    logger.info("executing job %s (task=%s)", job_id, self.request.id)
    asyncio.run(execute_job(job_id))
    return job_id


async def _heartbeat() -> None:
    async with AsyncSessionLocal() as db:
        await upsert_heartbeat(
            db,
            "worker",
            {
                "mode": "celery",
                "capabilities": probe_binary_capabilities(),
                "pid": __import__("os").getpid(),
                "updated": utcnow().isoformat(),
            },
        )
        await db.commit()


@celery_app.task(name="sudodesk.heartbeat")
def heartbeat_task() -> str:
    asyncio.run(_heartbeat())
    return "ok"
