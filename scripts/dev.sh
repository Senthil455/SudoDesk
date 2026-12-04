#!/usr/bin/env bash
# Start SudoDesk for local development through the pnpm/Turborepo workspace:
# FastAPI on :8000 and Vite on :5173.
# Usage: ./scripts/dev.sh  (run from the repository root)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v pnpm >/dev/null 2>&1; then
  echo "[sudodesk] pnpm is required; enable it with: corepack enable" >&2
  exit 1
fi

# Local development defaults: SQLite + inline execution. A root .env overrides
# these values when present, so the Compose file is not required.
export DATABASE_URL="${DATABASE_URL:-sqlite+aiosqlite:///./data/sudodesk.db}"
export EXECUTION_MODE="${EXECUTION_MODE:-inline}"

echo "[sudodesk] installing workspace dependencies"
pnpm install --frozen-lockfile

echo "[sudodesk] applying migrations and seeding the registry"
pnpm --filter sudodesk-backend migrate
pnpm --filter sudodesk-backend init

echo "[sudodesk] starting API on http://127.0.0.1:8000 and web UI on http://localhost:5173"
exec pnpm dev
