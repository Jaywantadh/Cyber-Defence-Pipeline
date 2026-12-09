#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${DB_PATH:-data/demo/audit_demo.db}"
API_PORT="${API_PORT:-8000}"
WEB_PORT="${WEB_PORT:-3000}"

if [[ -z "${DEMO_PASSWORD:-}" ]]; then
  echo "ERROR: DEMO_PASSWORD env var must be set." >&2
  exit 1
fi

export DB_PATH
export ADMIN_USERNAME="admin"
export ADMIN_PASSWORD="${DEMO_PASSWORD}"
export JWT_SECRET="${JWT_SECRET:-demo-local-jwt-secret-key-0123456789abcdef}"
export GUI_ORIGIN="http://localhost:${WEB_PORT}"
export API_ORIGIN="http://localhost:${API_PORT}"
export NEXT_PUBLIC_API_ORIGIN="http://localhost:${API_PORT}"
export DISABLE_LLM="${DISABLE_LLM:-1}"

python -m uvicorn api.main:app --host 127.0.0.1 --port "${API_PORT}" --workers 1 &
API_PID=$!
trap 'kill "${API_PID}" 2>/dev/null || true' EXIT

cd web
npm run dev -- -p "${WEB_PORT}"
