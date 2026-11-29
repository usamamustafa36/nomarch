#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ ! -d .venv ]; then
  python3 -m venv .venv
  .venv/bin/pip install -e shared/ -e backend/ -e gateway/ -e agent/ pytest pytest-asyncio
fi

export POLICIES_DIR="$ROOT/policies"

echo "Starting backend on :8000..."
cd backend && POLICIES_DIR="$POLICIES_DIR" ORG_API_KEY="${ORG_API_KEY:-dev-org-key}" ../.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 &
BACKEND_PID=$!

echo "Starting gateway on :8100..."
cd "$ROOT/gateway" && POLICIES_DIR="$POLICIES_DIR" USE_LLM=false ../.venv/bin/python -m gateway.main &
GATEWAY_PID=$!

echo "Backend PID: $BACKEND_PID, Gateway PID: $GATEWAY_PID"
echo "API: http://localhost:8000/docs"
echo "Gateway: http://localhost:8100/health"
wait
