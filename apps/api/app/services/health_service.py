from __future__ import annotations

import asyncio
import shutil
from datetime import datetime, timezone

import psutil
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import check_database, utcnow
from app.models import ServiceHeartbeat
from app.tools.registry import TOOLS


def probe_binary_capabilities() -> list[str]:
    capabilities = []
    for tool in TOOLS:
        if tool.runtime == "binary" and tool.binary and shutil.which(tool.binary):
            capabilities.append(tool.id)
    return sorted(set(capabilities))


async def probe_redis() -> tuple[bool, int | None, str]:
    import time

    import redis.asyncio as redis

    start = time.perf_counter()
    client = redis.from_url(settings.redis_url, socket_connect_timeout=2, socket_timeout=2)
    try:
        await client.ping()
        latency = int((time.perf_counter() - start) * 1000)
        return True, latency, "Redis is responding"
    except Exception as exc:
        return False, None, f"Redis unavailable: {exc.__class__.__name__}"
    finally:
        await client.aclose()


async def upsert_heartbeat(
    db: AsyncSession,
    service: str,
    metadata: dict,
) -> ServiceHeartbeat:
    row = await db.get(ServiceHeartbeat, service)
    if row is None:
        row = ServiceHeartbeat(service=service, metadata_json=metadata, last_seen=utcnow())
        db.add(row)
    else:
        row.last_seen = utcnow()
        row.metadata_json = metadata
    await db.flush()
    return row


async def get_heartbeat(db: AsyncSession, service: str) -> ServiceHeartbeat | None:
    return await db.get(ServiceHeartbeat, service)


def _age_seconds(dt: datetime | None) -> float:
    if dt is None:
        return 10**9
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (utcnow() - dt).total_seconds()


async def worker_capabilities(db: AsyncSession) -> tuple[bool, list[str], datetime | None]:
    heartbeat = await get_heartbeat(db, "worker")
    local_mode = settings.execution_mode in {"local", "inline"}
    if local_mode:
        # The API process hosts the executor; probe directly so the UI is truthful.
        capabilities = probe_binary_capabilities()
        await upsert_heartbeat(
            db,
            "worker",
            {"mode": "local", "capabilities": capabilities, "pid": None},
        )
        await db.commit()
        return True, capabilities, utcnow()
    if heartbeat is None or _age_seconds(heartbeat.last_seen) > settings.worker_heartbeat_stale_seconds:
        return False, [], heartbeat.last_seen if heartbeat else None
    capabilities = heartbeat.metadata_json.get("capabilities", []) if heartbeat.metadata_json else []
    return True, capabilities, heartbeat.last_seen


async def worker_available(db: AsyncSession) -> bool:
    available, _, _ = await worker_capabilities(db)
    return available


def resource_usage() -> dict:
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(".")
    try:
        load = [round(v, 2) for v in psutil.getloadavg()]
    except (AttributeError, OSError):
        load = [0.0, 0.0, 0.0]
    return {
        "cpu_percent": psutil.cpu_percent(interval=None),
        "memory_percent": memory.percent,
        "memory_used_mb": round(memory.used / (1024 * 1024), 1),
        "memory_total_mb": round(memory.total / (1024 * 1024), 1),
        "disk_percent": disk.percent,
        "disk_used_gb": round(disk.used / (1024**3), 1),
        "disk_total_gb": round(disk.total / (1024**3), 1),
        "process_count": len(psutil.pids()),
        "uptime_seconds": int(datetime.now().timestamp() - psutil.boot_time()),
        "load_average": load,
    }


async def collect_health(db: AsyncSession) -> dict:
    db_ok = await check_database()
    redis_ok, redis_latency, redis_detail = await probe_redis()
    worker_ok, capabilities, last_seen = await worker_capabilities(db)
    return {
        "database": {"ok": db_ok, "detail": "PostgreSQL/SQLite reachable" if db_ok else "Database unreachable"},
        "redis": {"ok": redis_ok, "latency_ms": redis_latency, "detail": redis_detail},
        "worker": {
            "ok": worker_ok,
            "detail": f"Execution worker online ({len(capabilities)} binary tool(s))"
            if worker_ok
            else "Execution worker heartbeat is stale or missing",
            "last_seen": last_seen,
            "capabilities": capabilities,
        },
    }
