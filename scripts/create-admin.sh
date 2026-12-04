#!/usr/bin/env bash
# Create or update a SudoDesk administrator. The password is prompted.
# Usage: ./scripts/create-admin.sh admin@example.com "Full Name"
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/apps/api"

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <email> [full name]" >&2
  exit 1
fi

EMAIL="$1"
NAME="${2:-SudoDesk Administrator}"

PYTHON="$ROOT/apps/api/.venv/Scripts/python.exe"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="$ROOT/apps/api/.venv/bin/python"
fi
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="$(command -v python3 || command -v python)"
fi

"$PYTHON" -m app.cli create-admin --email "$EMAIL" --name "$NAME"
