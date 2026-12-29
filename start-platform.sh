#!/usr/bin/env bash
# ============================================================================
#  AI System Audit Platform — Ubuntu Linux Native Launcher
#  Starts Audit Engine (FastAPI), Backend Gateway (Node.js), and Dashboard
#  (React) in their own process groups and cleanly reaps all trees on exit.
# ============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

# Import shared service-authentication secrets from backend/.env into process
# environment when not explicitly supplied (mirrors start-platform.ps1).
import_backend_shared_env() {
    local env_file="$ROOT_DIR/backend/.env"
    [[ -f "$env_file" ]] || return 0
    local var line val
    for var in AUDIT_API_KEY ENGINE_SERVICE_TOKEN MONGODB_URI REDIS_URL; do
        if [[ -n "${!var:-}" ]]; then
            continue
        fi
        line="$(grep -E "^${var}=" "$env_file" | tail -n 1 || true)"
        [[ -n "$line" ]] || continue
        val="${line#*=}"
        val="${val#"${val%%[![:space:]]*}"}"
        val="${val%"${val##*[![:space:]]}"}"
        if [[ ${#val} -ge 2 ]] && { [[ "$val" == \"*\" ]] || [[ "$val" == \'*\' ]]; }; then
            val="${val:1:${#val}-2}"
        fi
        export "${var}=${val}"
    done
}
import_backend_shared_env

echo ""
echo " ============================================================"
echo "   AI SYSTEM AUDIT PLATFORM - UBUNTU NATIVE STARTUP"
echo " ============================================================"
echo ""

echo " Running Ubuntu preflight checks..."
if ! bash "$ROOT_DIR/scripts/verify-stack.sh" --mode=host; then
    echo " [ERROR] Startup aborted. Fix the failed preflight checks and retry." >&2
    exit 1
fi

PYTHON_BIN="python3"
if [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
    PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
elif [[ -x "$ROOT_DIR/audit-engine/.venv/bin/python" ]]; then
    PYTHON_BIN="$ROOT_DIR/audit-engine/.venv/bin/python"
fi

export MONGODB_URI="${MONGODB_URI:-mongodb://127.0.0.1:27017/ai-audit-llm}"
export ENGINE_HOST="${ENGINE_HOST:-127.0.0.1}"
export ENGINE_PORT="${ENGINE_PORT:-8000}"

LOG_DIR="$ROOT_DIR/logs"
mkdir -p "$LOG_DIR"
ENGINE_LOG="$LOG_DIR/engine.log"
BACKEND_LOG="$LOG_DIR/backend.log"
FRONTEND_LOG="$LOG_DIR/frontend.log"
: > "$ENGINE_LOG"
: > "$BACKEND_LOG"
: > "$FRONTEND_LOG"

PIDS=()

cleanup() {
    echo ""
    echo " Shutting down platform process groups cleanly..."
    local pid
    for pid in "${PIDS[@]:-}"; do
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
        fi
    done
    sleep 2
    for pid in "${PIDS[@]:-}"; do
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
        fi
    done
    echo " Shutdown complete."
}
trap cleanup EXIT INT TERM

# Launch each component in a dedicated POSIX session (setsid) so killpg reaps
# every child worker cleanly.
echo " Starting components..."
echo "   Python : $PYTHON_BIN"
echo "   Node   : $(command -v node)"

(
    cd "$ROOT_DIR/audit-engine"
    exec setsid "$PYTHON_BIN" run.py >>"$ENGINE_LOG" 2>&1
) &
PIDS+=($!)

(
    cd "$ROOT_DIR/backend"
    exec setsid npm start >>"$BACKEND_LOG" 2>&1
) &
PIDS+=($!)

(
    cd "$ROOT_DIR/frontend"
    exec setsid npm start >>"$FRONTEND_LOG" 2>&1
) &
PIDS+=($!)

echo ""
echo "   [1] Audit Engine Core   -> http://${ENGINE_HOST}:${ENGINE_PORT}   (PGID ${PIDS[0]})"
echo "   [2] LLM Backend Gateway -> http://127.0.0.1:5000   (PGID ${PIDS[1]})"
echo "   [3] Audit Dashboard UI  -> http://127.0.0.1:3000   (PGID ${PIDS[2]})"
echo ""
echo "   Streaming logs from $LOG_DIR. Press Ctrl+C to stop all services."
echo ""

tail -n 20 -f "$ENGINE_LOG" "$BACKEND_LOG" "$FRONTEND_LOG"
