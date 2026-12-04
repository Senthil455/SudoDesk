#!/bin/sh
set -eu

echo "[sudodesk] applying database migrations"
alembic upgrade head

echo "[sudodesk] seeding tool registry and default configuration"
python -m app.cli init

exec "$@"
