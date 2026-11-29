#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

LAN_IP="$(hostname -I | awk '{print $1}')"
export POLICIES_DIR="$ROOT/policies"
export GEMINI_MODEL="${GEMINI_MODEL:-gemini-2.0-flash}"

if [ ! -d .venv ]; then
  echo "Run: pip install -e shared/ -e backend/ -e gateway/ -e agent/"
  exit 1
fi

echo "=============================================="
echo " Compliance Server"
echo " LAN IP: $LAN_IP"
echo " LLM: Gemini $GEMINI_MODEL (deterministic fallback if no key)"
echo "=============================================="

if [ -z "${GEMINI_API_KEY:-}" ]; then
  echo "NOTE: GEMINI_API_KEY not set — set it here or paste a key in the frontend Settings page."
fi

pkill -f "uvicorn app.main" 2>/dev/null || true
pkill -f "gateway.main" 2>/dev/null || true
sleep 1

cd "$ROOT/backend"
POLICIES_DIR="$POLICIES_DIR" \
  ORG_API_KEY="${ORG_API_KEY:-dev-org-key}" \
  ../.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 &
echo "Backend  :8000"

cd "$ROOT/gateway"
POLICIES_DIR="$POLICIES_DIR" \
  GEMINI_API_KEY="${GEMINI_API_KEY:-}" \
  GEMINI_MODEL="$GEMINI_MODEL" \
  USE_LLM=true \
  ../.venv/bin/python -m gateway.main &
echo "Gateway  :8100 (MCP + Gemini LLM)"

cd "$ROOT/frontend"
if [ ! -d node_modules ]; then npm install --silent; fi
NEXT_PUBLIC_API_URL="http://${LAN_IP}:8000" \
NEXT_PUBLIC_GATEWAY_URL="http://${LAN_IP}:8100" \
NEXT_PUBLIC_GATEWAY_API_KEY=dev-gateway-key \
HOSTNAME=0.0.0.0 npm run dev -- --port 3000 &
echo "Frontend :3000"

echo ""
echo "Verify LLM: curl http://localhost:8100/health"
echo "Generate policies: POST http://localhost:8100/v1/generate_policies"
echo "Reload policies: curl -X POST http://localhost:8000/v1/orgs/org-demo/policies/reload"
echo ""
wait
