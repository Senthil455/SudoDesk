#!/usr/bin/env bash
# Start SudoDesk for local development: FastAPI on :8000 and Vite on :5173.
# Usage: ./scripts/dev.sh  (run from the repository root)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "[sudodesk] created .env from the example; set SECRET_KEY before production use"
fi

# Prefer the backend virtualenv when present.
PYTHON="$ROOT/backend/.venv/Scripts/python.exe"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="$ROOT/backend/.venv/bin/python"
fi
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="$(command -v python3 || command -v python)"
fi

echo "[sudodesk] applying migrations and seeding the registry"
(
  cd backend
  "$PYTHON" -m alembic upgrade head
  "$PYTHON" -m app.cli init
)

cleanup() {
  kill 0 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[sudodesk] starting API on http://127.0.0.1:8000"
(
  cd backend
  ENVIRONMENT="${ENVIRONMENT:-development}" \
  AUTO_CREATE_DB=false \
  EXECUTION_MODE="${EXECUTION_MODE:-inline}" \
  "$PYTHON" -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
) &

echo "[sudodesk] starting web UI on http://localhost:5173"
(
  cd frontend
  if [[ ! -d node_modules ]]; then
    npm install
  fi
  npm run dev
) &

wait
