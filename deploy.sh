#!/usr/bin/env bash
#
# NOMARCH — one-shot deployer.
#
#   ./deploy.sh                 install everything + start (auto-detects this host's IP)
#   ./deploy.sh --host 1.2.3.4  pin the address agents/browsers use to reach this box
#   ./deploy.sh --gemini-key K  set the server-side LLM key (self-healing + generation)
#   ./deploy.sh start|stop|restart|status|logs
#   ./deploy.sh config          show resolved host/URLs/creds without starting anything
#
# It provisions the Python venv, backend, gateway and frontend, wires every
# service to the chosen host, generates and *persists* secrets (so re-runs are
# stable), applies DB migrations + seeds the superadmin, and starts all three
# as background services. Native install — no Docker, no domain, no DNS needed.
# For a domain + automatic-HTTPS stack instead, use docker-compose.yml.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

# --- Layout -------------------------------------------------------------------
ENV_FILE="$ROOT/.env.nomarch"          # persisted secrets/config (git-ignored)
RUN_DIR="$ROOT/.nomarch/run"           # pid files
LOG_DIR="$ROOT/.nomarch/logs"          # service logs
VENV="$ROOT/.venv"
BACKEND_PORT="${BACKEND_PORT:-8000}"
GATEWAY_PORT="${GATEWAY_PORT:-8100}"
FRONTEND_PORT="${FRONTEND_PORT:-3000}"
mkdir -p "$RUN_DIR" "$LOG_DIR"

c() { printf '\033[%sm%s\033[0m' "$1" "$2"; }          # color
info() { echo "$(c '1;36' '›') $*"; }
ok()   { echo "$(c '1;32' '✓') $*"; }
warn() { echo "$(c '1;33' '!') $*" >&2; }
die()  { echo "$(c '1;31' '✗') $*" >&2; exit 1; }

gen() { openssl rand -base64 24 2>/dev/null | tr -d '/+=' | cut -c1-32 || head -c24 /dev/urandom | base64 | tr -d '/+=' ; }

# --- Args ---------------------------------------------------------------------
CMD="up"
HOST=""; GEMINI_KEY=""; ADMIN_EMAIL=""; ADMIN_PASSWORD=""; REQUIRE_LOGIN=""
INSTALL_DEPS=0
while [ $# -gt 0 ]; do
  case "$1" in
    up|start|stop|restart|status|logs|config) CMD="$1" ;;
    --host) HOST="${2:?}"; shift ;;
    --gemini-key) GEMINI_KEY="${2:?}"; shift ;;
    --admin-email) ADMIN_EMAIL="${2:?}"; shift ;;
    --admin-password) ADMIN_PASSWORD="${2:?}"; shift ;;
    --require-login) REQUIRE_LOGIN="true" ;;
    --install-deps) INSTALL_DEPS=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//' | head -20; exit 0 ;;
    *) die "Unknown argument: $1 (try --help)" ;;
  esac
  shift
done

detect_host() {
  # Prefer an explicit --host, else the primary non-loopback IPv4 of this box.
  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  [ -n "$ip" ] || ip="127.0.0.1"
  echo "$ip"
}

# --- Persisted env: generate secrets once, reuse forever ----------------------
load_or_create_env() {
  # shellcheck disable=SC1090
  [ -f "$ENV_FILE" ] && source "$ENV_FILE"

  HOST="${HOST:-${NOMARCH_HOST:-$(detect_host)}}"
  ADMIN_EMAIL="${ADMIN_EMAIL:-${NOMARCH_ADMIN_EMAIL:-admin@nomarch.local}}"
  ADMIN_PASSWORD="${ADMIN_PASSWORD:-${NOMARCH_ADMIN_PASSWORD:-$(gen | cut -c1-16)}}"
  SECRET_KEY="${NOMARCH_SECRET_KEY:-$(gen)}"
  ADMIN_API_KEY="${NOMARCH_ADMIN_API_KEY:-$(gen)}"
  GATEWAY_API_KEY="${NOMARCH_GATEWAY_API_KEY:-$(gen)}"
  ORG_API_KEY="${NOMARCH_ORG_API_KEY:-$(gen)}"
  ENROLLMENT_TOKEN="${NOMARCH_ENROLLMENT_TOKEN:-$(gen)}"
  GEMINI_KEY="${GEMINI_KEY:-${NOMARCH_GEMINI_KEY:-}}"
  XAI_KEY="${XAI_KEY:-${NOMARCH_XAI_API_KEY:-}}"
  LLM_PROVIDER_SEL="${NOMARCH_LLM_PROVIDER:-auto}"
  GROK_MODEL_SEL="${NOMARCH_GROK_MODEL:-grok-4.5}"
  REQUIRE_LOGIN="${REQUIRE_LOGIN:-${NOMARCH_REQUIRE_LOGIN:-true}}"

  cat > "$ENV_FILE" <<EOF
# NOMARCH deploy config — generated $(date -u +%Y-%m-%dT%H:%M:%SZ). Keep secret.
NOMARCH_HOST=$HOST
NOMARCH_ADMIN_EMAIL=$ADMIN_EMAIL
NOMARCH_ADMIN_PASSWORD=$ADMIN_PASSWORD
NOMARCH_SECRET_KEY=$SECRET_KEY
NOMARCH_ADMIN_API_KEY=$ADMIN_API_KEY
NOMARCH_GATEWAY_API_KEY=$GATEWAY_API_KEY
NOMARCH_ORG_API_KEY=$ORG_API_KEY
NOMARCH_ENROLLMENT_TOKEN=$ENROLLMENT_TOKEN
NOMARCH_GEMINI_KEY=$GEMINI_KEY
NOMARCH_XAI_API_KEY=$XAI_KEY
NOMARCH_LLM_PROVIDER=$LLM_PROVIDER_SEL
NOMARCH_GROK_MODEL=$GROK_MODEL_SEL
NOMARCH_REQUIRE_LOGIN=$REQUIRE_LOGIN
EOF
  chmod 600 "$ENV_FILE"
  API_URL="http://$HOST:$BACKEND_PORT"
  GATEWAY_URL="http://$HOST:$GATEWAY_PORT"
}

# --- Prerequisites ------------------------------------------------------------
ensure_prereqs() {
  local missing=()
  command -v python3 >/dev/null || missing+=("python3")
  command -v node    >/dev/null || missing+=("nodejs")
  command -v npm     >/dev/null || missing+=("npm")
  command -v openssl >/dev/null || missing+=("openssl")
  if [ ${#missing[@]} -gt 0 ]; then
    if [ "$INSTALL_DEPS" = "1" ] && command -v apt-get >/dev/null; then
      info "Installing missing packages: ${missing[*]}"
      sudo apt-get update -qq && sudo apt-get install -y python3 python3-venv python3-pip nodejs npm openssl
    else
      die "Missing: ${missing[*]}. Install them (e.g. 'sudo apt-get install python3 python3-venv nodejs npm openssl') or re-run with --install-deps."
    fi
  fi
  python3 -c 'import sys; sys.exit(0 if sys.version_info>=(3,10) else 1)' \
    || die "Python 3.10+ required (found $(python3 -V))."
}

# --- Install ------------------------------------------------------------------
install_backend() {
  if [ ! -d "$VENV" ]; then
    info "Creating Python venv…"
    python3 -m venv "$VENV"
  fi
  info "Installing backend + gateway + agent (editable)…"
  "$VENV/bin/pip" install --quiet --upgrade pip
  "$VENV/bin/pip" install --quiet -e shared/ -e backend/ -e gateway/ -e agent/
  ok "Python services installed."
}

build_frontend() {
  cd "$ROOT/frontend"
  if [ ! -d node_modules ]; then
    info "Installing frontend dependencies (npm)… this can take a few minutes."
    npm install --no-audit --no-fund --silent
  fi
  info "Building the frontend for production…"
  NEXT_PUBLIC_API_URL="http://127.0.0.1:$BACKEND_PORT" \
  NEXT_PUBLIC_GATEWAY_URL="http://127.0.0.1:$GATEWAY_PORT" \
  NEXT_PUBLIC_GATEWAY_API_KEY="$GATEWAY_API_KEY" \
    npm run build >"$LOG_DIR/frontend-build.log" 2>&1 \
      || { tail -30 "$LOG_DIR/frontend-build.log"; die "Frontend build failed (see $LOG_DIR/frontend-build.log)."; }
  cd "$ROOT"
  ok "Frontend built."
}

# --- Process management -------------------------------------------------------
_pid()      { cat "$RUN_DIR/$1.pid" 2>/dev/null || echo ""; }
_alive()    { local p; p="$(_pid "$1")"; [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }
_spawn() {  # name, workdir, command...
  local name="$1" wd="$2"; shift 2
  if _alive "$name"; then warn "$name already running (pid $(_pid "$name"))."; return; fi
  # Run each service as its own session leader (setsid), with all std fds off
  # the terminal/pipe so `up` returns to the shell. The service records its own
  # pid (== session/group leader), so stop can kill the whole tree (e.g. npm +
  # next-server) via the process group.
  WD="$wd" PIDFILE="$RUN_DIR/$name.pid" LOGFILE="$LOG_DIR/$name.log" \
    setsid bash -c 'cd "$WD"; echo $$ >"$PIDFILE"; exec "$@" >"$LOGFILE" 2>&1 </dev/null' _ "$@" &
  disown 2>/dev/null || true
  sleep 1
  _alive "$name" && ok "$name started (pid $(_pid "$name")) → $LOG_DIR/$name.log" \
                  || { tail -20 "$LOG_DIR/$name.log"; die "$name failed to start."; }
}

start_services() {
  info "Starting services (host $HOST)…"
  # Backend :8000 — applies migrations + seeds the superadmin on startup.
  POLICIES_DIR="$ROOT/policies" \
  PUBLIC_API_URL="$API_URL" GATEWAY_URL="$GATEWAY_URL" \
  SECRET_KEY="$SECRET_KEY" ADMIN_API_KEY="$ADMIN_API_KEY" \
  ORG_API_KEY="$ORG_API_KEY" GATEWAY_API_KEY="$GATEWAY_API_KEY" \
  ENROLLMENT_TOKEN="$ENROLLMENT_TOKEN" \
  ADMIN_EMAIL="$ADMIN_EMAIL" ADMIN_PASSWORD="$ADMIN_PASSWORD" \
  LLM_PROVIDER="$LLM_PROVIDER_SEL" GEMINI_API_KEY="$GEMINI_KEY" \
  XAI_API_KEY="$XAI_KEY" GROK_MODEL="$GROK_MODEL_SEL" \
    _spawn backend "$ROOT/backend" \
      "$VENV/bin/uvicorn" app.main:app --host 0.0.0.0 --port "$BACKEND_PORT"

  # Gateway :8100 — its own API key is the shared GATEWAY_API_KEY.
  POLICIES_DIR="$ROOT/policies" \
  ORG_API_KEY="$GATEWAY_API_KEY" GATEWAY_API_KEY="$GATEWAY_API_KEY" \
  USE_LLM=true LLM_PROVIDER="$LLM_PROVIDER_SEL" \
  GEMINI_API_KEY="$GEMINI_KEY" GEMINI_MODEL="${NOMARCH_GEMINI_MODEL:-gemini-2.0-flash}" \
  XAI_API_KEY="$XAI_KEY" GROK_MODEL="$GROK_MODEL_SEL" \
    _spawn gateway "$ROOT/gateway" \
      "$VENV/bin/python" -m gateway.main

  # Frontend :3000 — production server; browser calls same-origin /api proxies.
  NEXT_PUBLIC_API_URL="http://127.0.0.1:$BACKEND_PORT" \
  GATEWAY_URL="http://127.0.0.1:$GATEWAY_PORT" GATEWAY_API_KEY="$GATEWAY_API_KEY" \
  BACKEND_API_KEY="$ADMIN_API_KEY" REQUIRE_LOGIN="$REQUIRE_LOGIN" \
  PORT="$FRONTEND_PORT" HOSTNAME=0.0.0.0 \
    _spawn frontend "$ROOT/frontend" \
      npm run start -- --port "$FRONTEND_PORT" --hostname 0.0.0.0
}

# Ensure the superadmin exists with the password we print — idempotent, so the
# printed credentials work whether the DB is brand-new or already seeded.
ensure_superadmin() {
  ( cd "$ROOT/backend" && ADMIN_EMAIL="$ADMIN_EMAIL" ADMIN_PASSWORD="$ADMIN_PASSWORD" \
    "$VENV/bin/python" - <<'PY' 2>>"$LOG_DIR/backend.log"
import os
from app.database import SessionLocal, init_db, User
from app.auth import hash_password
init_db()
db = SessionLocal()
email, pw = os.environ["ADMIN_EMAIL"], os.environ["ADMIN_PASSWORD"]
u = db.query(User).filter(User.email == email).first()
if u:
    u.password_hash = hash_password(pw); u.role = "superadmin"
else:
    db.add(User(email=email, password_hash=hash_password(pw), role="superadmin"))
db.commit(); db.close()
PY
  ) && ok "Superadmin ensured ($ADMIN_EMAIL)."
}

stop_services() {
  for name in frontend gateway backend; do
    local p; p="$(_pid "$name")"
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      # Negative pid = the whole process group (service + its children).
      kill -TERM "-$p" 2>/dev/null || kill -TERM "$p" 2>/dev/null
      ok "$name stopped."
    fi
    rm -f "$RUN_DIR/$name.pid"
  done
}

status() {
  for name in backend gateway frontend; do
    if _alive "$name"; then echo "  $(c '1;32' '●') $name  pid $(_pid "$name")"
    else echo "  $(c '1;31' '○') $name  stopped"; fi
  done
}

wait_healthy() {
  local url="$1" n=0
  until curl -sf -o /dev/null "$url" 2>/dev/null; do
    n=$((n+1)); [ "$n" -gt 30 ] && return 1; sleep 1
  done
}

print_summary() {
  echo
  echo "$(c '1;35' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━')"
  echo "$(c '1;37' '  NOMARCH is live')"
  echo "$(c '1;35' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━')"
  echo "  Dashboard : $(c '1;36' "http://$HOST:$FRONTEND_PORT")"
  echo "  API       : http://$HOST:$BACKEND_PORT"
  echo "  Gateway   : http://$HOST:$GATEWAY_PORT"
  echo
  echo "  Superadmin: $(c '1;37' "$ADMIN_EMAIL")"
  echo "  Password  : $(c '1;37' "$ADMIN_PASSWORD")"
  echo
  echo "  Enroll agents from the dashboard → Agents → Add an agent."
  echo "  Every installer (.exe / .bat / one-liner) auto-points at this host."
  [ -z "$GEMINI_KEY" ] && warn "No LLM key set — self-healing/generation use the deterministic fallback. Add one with: ./deploy.sh --gemini-key <KEY>"
  echo "  Secrets saved in .env.nomarch (keep it safe). Manage with: ./deploy.sh {status|stop|restart|logs}"
  echo
}

# --- Dispatch -----------------------------------------------------------------
case "$CMD" in
  up)
    load_or_create_env
    ensure_prereqs
    install_backend
    build_frontend
    stop_services
    start_services
    if wait_healthy "http://127.0.0.1:$BACKEND_PORT/v1/NomarchAgentSetup.exe"; then ok "Backend healthy."; else warn "Backend didn't answer in time — check $LOG_DIR/backend.log"; fi
    ensure_superadmin
    wait_healthy "http://127.0.0.1:$FRONTEND_PORT" && ok "Frontend healthy." || warn "Frontend slow to start — check $LOG_DIR/frontend.log"
    print_summary
    ;;
  start)   load_or_create_env; start_services; status ;;
  stop)    stop_services ;;
  restart) load_or_create_env; stop_services; start_services; status ;;
  status)  status ;;
  logs)    tail -n 40 -F "$LOG_DIR"/*.log ;;
  config)  load_or_create_env; info "Resolved configuration (nothing started):"; print_summary ;;
esac
