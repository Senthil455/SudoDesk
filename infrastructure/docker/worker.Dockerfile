FROM python:3.12-slim AS worker

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# No security tooling needs to be installed here: every catalog tool runs from
# in-process Python code (standard library + httpx + cryptography). That keeps
# behaviour identical on Linux, macOS and Windows and removes the per-distro
# package drift that used to make entries report "unavailable".
#
# The worker only needs the PostgreSQL client library and a tiny init process.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpq5 tini ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app

RUN groupadd --gid 10001 sudodesk \
    && useradd --uid 10001 --gid sudodesk --create-home --shell /usr/sbin/nologin sudodesk \
    && mkdir -p /data/uploads /data/reports /data/terminal /tmp/sudodesk \
    && chown -R sudodesk:sudodesk /app /data /tmp/sudodesk

USER sudodesk
ENV TMPDIR=/tmp/sudodesk

HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD celery -A app.workers.celery_app.celery_app inspect ping -d "celery@$(hostname)" --timeout 5 || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["celery", "-A", "app.workers.celery_app.celery_app", "worker", "--loglevel=INFO", "--concurrency=2"]
