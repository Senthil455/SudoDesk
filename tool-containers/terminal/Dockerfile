FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends bash coreutils procps tini ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /gateway
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY gateway.py ./

RUN groupadd --gid 10001 sudodesk \
    && useradd --uid 10001 --gid sudodesk --home-dir /workspaces --shell /usr/sbin/nologin sudodesk \
    && mkdir -p /workspaces \
    && chown -R sudodesk:sudodesk /workspaces /gateway

USER sudodesk
ENV TERMINAL_WORKSPACE_ROOT=/workspaces

EXPOSE 8081 8082

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import socket; s=socket.create_connection(('127.0.0.1', 8082), 3); s.close()"

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "-u", "gateway.py"]
