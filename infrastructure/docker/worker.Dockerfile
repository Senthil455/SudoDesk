FROM python:3.12-slim AS worker

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Security binaries are installed here, in the isolated execution image, rather
# than in the API image. Nmap runs unprivileged (TCP connect / discovery);
# privileged OS fingerprinting is intentionally not available.
#
# Keep this list aligned with the registry's job-capable binary tools:
# nmap, traceroute, exiftool, binwalk and openssl. Fixed-argv adapters for
# WhatWeb, Nikto, Nuclei, SearchSploit, ZAP, Metasploit (search-only), Volatility
# 3, John, Hashcat and Autopsy/Sleuth Kit are implemented but their binaries (and
# Nuclei's template bundle) are deliberately not installed by default, so they
# report unavailable. Add them to a custom worker image only after reviewing
# their update process, resource needs and data-handling policy.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpq5 tini ca-certificates openssl \
        nmap traceroute \
        libimage-exiftool-perl binwalk file \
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
