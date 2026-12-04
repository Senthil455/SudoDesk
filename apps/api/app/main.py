from __future__ import annotations

import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.middleware.base import BaseHTTPMiddleware

from app import __version__
from app.api.v1 import admin, auth, crypto, dashboard, files, jobs, reports, terminal, tools
from app.core.config import settings
from app.core.database import AsyncSessionLocal, check_database, engine
from app.core.errors import RateLimitError, register_exception_handlers
from app.core.logging import configure_logging, logger, request_id_ctx
from app.core.rate_limit import rate_limiter
from app.models import Base
from app.services.audit import client_ip
from app.services.health_service import probe_redis, worker_capabilities
from app.services.seed import initialize_database


class ObservabilityMiddleware(BaseHTTPMiddleware):
    """Request IDs, security headers, basic rate limiting and access logging."""

    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("x-request-id", "")[:80] or str(uuid.uuid4())
        token = request_id_ctx.set(request_id)
        started = time.perf_counter()
        is_api = request.url.path.startswith(settings.api_prefix)
        try:
            if is_api and request.method != "OPTIONS":
                try:
                    await rate_limiter.check(
                        f"http:{client_ip(request)}",
                        limit=settings.rate_limit_per_minute,
                        window_seconds=60,
                    )
                except RateLimitError as exc:
                    return JSONResponse(
                        status_code=429,
                        content={
                            "detail": exc.message,
                            "error": {"code": exc.code, "message": exc.message},
                        },
                        headers={"Retry-After": "60", "X-Request-ID": request_id},
                    )
            response = await call_next(request)
        finally:
            duration = int((time.perf_counter() - started) * 1000)
            logger.info(
                "%s %s -> %s (%dms)",
                request.method,
                request.url.path,
                getattr(locals().get("response", None), "status_code", "error"),
                duration,
                extra={"duration_ms": duration, "request_id": request_id},
            )
            request_id_ctx.reset(token)

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        if is_api:
            response.headers["Cache-Control"] = "no-store"
        if request.url.path not in {"/docs", "/redoc", "/openapi.json"}:
            response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        if settings.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging(settings.environment, settings.debug)
    settings.ensure_directories()
    logger.info("starting SudoDesk %s (%s mode)", settings.version, settings.execution_mode)
    try:
        if settings.auto_create_db:
            if settings.environment == "production":
                logger.warning("AUTO_CREATE_DB is ignored in production; run Alembic migrations instead")
            else:
                async with engine.begin() as conn:
                    await conn.run_sync(Base.metadata.create_all)
        await initialize_database()
        async with AsyncSessionLocal() as db:
            ok, capabilities, _ = await worker_capabilities(db)
            await db.commit()
        logger.info("database ready; execution worker online=%s; binaries=%s", ok, len(capabilities))
    except Exception:
        logger.exception(
            "database initialization failed; run migrations before serving traffic (alembic upgrade head)"
        )
    yield
    await engine.dispose()
    logger.info("SudoDesk stopped")


app = FastAPI(
    title="SudoDesk API",
    summary="One desk. Every security tool.",
    description=(
        "SudoDesk is an authorized security workbench with isolated tool execution, "
        "real job telemetry, evidence analysis, reporting and audit logging. "
        "The default target policy restricts active testing to loopback/private lab networks "
        "and explicitly authorized targets."
    ),
    version=__version__,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    contact={"name": "SudoDesk Security", "url": "https://example.invalid/sudodesk"},
    license_info={"name": "Apache-2.0", "identifier": "Apache-2.0"},
)

app.add_middleware(ObservabilityMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept", "X-CSRF-Token", "X-Request-ID"],
    expose_headers=["X-Request-ID", "Content-Disposition"],
    max_age=600,
)
register_exception_handlers(app)

for api_router in (
    auth.router,
    tools.router,
    jobs.router,
    reports.router,
    dashboard.router,
    crypto.router,
    files.router,
    terminal.router,
    admin.router,
):
    app.include_router(api_router, prefix=settings.api_prefix)


@app.get("/", tags=["Service"], include_in_schema=False)
async def index() -> dict:
    return {
        "service": "SudoDesk",
        "tagline": "One Desk. Every Security Tool.",
        "version": __version__,
        "environment": settings.environment,
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health", tags=["Health"])
async def health() -> dict:
    db_ok = await check_database()
    redis_ok, _, _ = await probe_redis()
    worker_status = "offline"
    if db_ok:
        try:
            async with AsyncSessionLocal() as session:
                worker_ok, _, _ = await worker_capabilities(session)
                await session.commit()
            worker_status = "online" if worker_ok else "offline"
        except Exception:
            worker_status = "offline"
    return {
        "status": "ok" if db_ok else "degraded",
        "version": __version__,
        "environment": settings.environment,
        "database": db_ok,
        "redis": redis_ok,
        "worker": worker_status,
    }


@app.get("/api/v1/system/ping", tags=["Health"])
async def ping() -> dict:
    """Lightweight dependency probe used by container health checks."""
    db_ok = await check_database()
    status = 200 if db_ok else 503
    content = {
        "status": "ok" if db_ok else "degraded",
        "database": db_ok,
        "version": __version__,
    }
    from fastapi.responses import JSONResponse as _JSONResponse

    return _JSONResponse(status_code=status, content=content)
