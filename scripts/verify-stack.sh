#!/usr/bin/env bash
# ============================================================================
#  AI System Audit Platform — Ubuntu Linux Preflight & Gate G1-G5 Verifier
#  Usage: bash scripts/verify-stack.sh [--mode=host|docker]
# ============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="docker"
for arg in "$@"; do
    case "$arg" in
        --mode=host) MODE="host" ;;
        --mode=docker) MODE="docker" ;;
    esac
done

PASS=0
FAIL=0
WARN=0

ok()   { echo "  [OK]   $1"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $1${2:+  -> $2}"; FAIL=$((FAIL + 1)); }
warn() { echo "  [WARN] $1"; WARN=$((WARN + 1)); }

port_open() {
    local host="$1" port="$2"
    timeout 1 bash -c "</dev/tcp/${host}/${port}" >/dev/null 2>&1
}

echo ""
echo " ============================================================"
echo "   UBUNTU PREFLIGHT CHECK - AI System Audit Platform ($MODE)"
echo " ============================================================"
echo ""

echo " [G1] Operating System & Runtimes"
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    if [[ "${ID:-}" == "ubuntu" ]]; then
        ok "Ubuntu detected (${PRETTY_NAME:-Ubuntu})"
    else
        warn "Non-Ubuntu Linux detected (${PRETTY_NAME:-unknown}); Ubuntu 22.04/24.04 LTS recommended"
    fi
fi

if command -v docker >/dev/null 2>&1; then
    if docker info >/dev/null 2>&1; then
        ok "Docker Engine reachable ($(docker version --format '{{.Server.Version}}' 2>/dev/null || echo 'ok'))"
    else
        fail "Docker CLI installed but daemon unreachable" "sudo systemctl enable --now docker"
    fi
else
    if [[ "$MODE" == "docker" ]]; then
        fail "docker not found on PATH" "Run deploy/ubuntu/install.sh"
    else
        warn "docker not found - external containerized scanner adapters will be unavailable"
    fi
fi

if docker compose version >/dev/null 2>&1; then
    ok "Docker Compose plugin available"
elif [[ "$MODE" == "docker" ]]; then
    fail "docker compose plugin missing" "sudo apt-get install -y docker-compose-plugin"
fi

if [[ "$MODE" == "host" ]]; then
    PYTHON_BIN="python3"
    [[ -x "$ROOT_DIR/.venv/bin/python" ]] && PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
    if command -v "$PYTHON_BIN" >/dev/null 2>&1; then
        ok "Python runtime ($("$PYTHON_BIN" --version 2>&1))"
        for pkg in fastapi uvicorn httpx pydantic pymongo; do
            if "$PYTHON_BIN" -c "import ${pkg}" >/dev/null 2>&1; then
                ok "python package: $pkg"
            else
                fail "python package missing: $pkg" "pip install -r audit-engine/requirements.txt"
            fi
        done
    else
        fail "python3 not found" "sudo apt-get install -y python3 python3-venv"
    fi

    if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
        ok "Node.js runtime ($(node -v))"
    else
        fail "node/npm not found" "Install Node.js 20 LTS"
    fi

    [[ -d "$ROOT_DIR/backend/node_modules" ]] && ok "backend/node_modules present" || fail "backend/node_modules missing" "cd backend && npm ci"
    [[ -d "$ROOT_DIR/frontend/node_modules" ]] && ok "frontend/node_modules present" || fail "frontend/node_modules missing" "cd frontend && npm ci"
fi

echo " [G1/G2] Configuration, Secrets & Workspace Parity"
if [[ -f "$ROOT_DIR/backend/.env" ]]; then
    ok "backend/.env present"
    if command -v node >/dev/null 2>&1 && [[ -f "$ROOT_DIR/backend/config/validate-host-config.js" ]]; then
        if node "$ROOT_DIR/backend/config/validate-host-config.js" >/dev/null 2>&1; then
            ok "backend encryption, session & gateway secrets validated"
        else
            fail "backend secret validation failed" "Run: node backend/config/validate-host-config.js"
        fi
    fi
elif [[ -f "$ROOT_DIR/.env" ]]; then
    ok "Root .env present for Docker Compose"
else
    fail "No .env or backend/.env found" "Copy deploy/ubuntu/.env.ubuntu.example to .env and populate secrets"
fi

SCANNER_TMP="${AUDIT_SCANNER_HOST_WORK_DIR:-/var/lib/ai-audit/scanner-tmp}"
if [[ -d "$SCANNER_TMP" ]]; then
    ok "Scanner workspace directory exists ($SCANNER_TMP)"
else
    warn "Scanner DooD workspace ($SCANNER_TMP) does not exist yet (created by deploy/ubuntu/install.sh)"
fi

ENGINE_DATA_DIR="${AUDIT_DATA_HOST_DIR:-/var/lib/ai-audit/engine-data}"
if [[ -d "$ENGINE_DATA_DIR" ]]; then
    ok "Engine DooD data directory exists ($ENGINE_DATA_DIR)"
else
    warn "Engine DooD data directory ($ENGINE_DATA_DIR) does not exist yet (created by deploy/ubuntu/install.sh)"
fi

if [[ "$MODE" == "docker" ]] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    for img in \
        ai-audit-llm-redteam:3.2 \
        ai-audit-mcp-a2a:3.2 \
        ai-audit-ml-adversarial:3.2 \
        ai-audit-model-forensics:3.2 \
        ai-audit-voice-adversarial:3.2 \
        ai-audit-mlops-prober:3.2 \
        semgrep/semgrep:1.102.0 \
        aquasec/trivy:0.58.2 \
        zricethezav/gitleaks:v8.22.1; do
        if docker image inspect "$img" >/dev/null 2>&1; then
            ok "Scanner image cached: $img"
        else
            warn "Scanner image not cached yet: $img (built/pulled by deploy/ubuntu/install.sh)"
        fi
    done
    if docker volume inspect ai-audit-trivy-cache >/dev/null 2>&1; then
        ok "Trivy offline DB cache volume present (ai-audit-trivy-cache)"
    else
        warn "Trivy cache volume ai-audit-trivy-cache missing (seeded by deploy/ubuntu/install.sh)"
    fi
fi

echo " [G4/G5] Unicode PDF Fonts & Nginx SSE Configuration"
FONT_FOUND=0
for fp in \
    /usr/share/fonts/truetype/noto/NotoSansDevanagari-Regular.ttf \
    /usr/share/fonts/truetype/noto/NotoSans-Regular.ttf \
    /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf; do
    if [[ -f "$fp" ]]; then
        ok "Unicode PDF font available ($fp)"
        FONT_FOUND=1
        break
    fi
done
if [[ "$FONT_FOUND" -eq 0 ]]; then
    warn "No Noto/DejaVu Unicode TTF font installed on host (sudo apt-get install -y fonts-noto-core fonts-dejavu-core)"
fi

if grep -q "/api/audit/runs/\[\^/\]+/events" "$ROOT_DIR/frontend/nginx.conf" 2>/dev/null; then
    ok "frontend/nginx.conf SSE zero-buffering route (/api/audit/runs/[^/]+/events) configured"
else
    fail "frontend/nginx.conf missing SSE zero-buffering location block"
fi

echo " [G1/G3] Service & Port Checks"
if [[ "$MODE" == "host" ]]; then
    if port_open 127.0.0.1 27017; then
        ok "MongoDB reachable on 127.0.0.1:27017"
    else
        fail "MongoDB unreachable on 127.0.0.1:27017" "Start mongod or MongoDB container"
    fi
    for p in 8000 5000 3000; do
        if port_open 127.0.0.1 "$p"; then
            fail "Host port $p already occupied" "Stop existing listener before host launch"
        else
            ok "Host port $p is free"
        fi
    done
else
    if [[ -f "$ROOT_DIR/deploy/ubuntu/docker-compose.ubuntu.yml" ]]; then
        ok "deploy/ubuntu/docker-compose.ubuntu.yml present"
    else
        fail "deploy/ubuntu/docker-compose.ubuntu.yml missing"
    fi
    if port_open 127.0.0.1 6379; then
        ok "Redis reachable on localhost:6379"
    else
        warn "Redis not published on host (expected in hardened Compose mode where Redis is internal-only)"
    fi
fi

echo ""
echo " ============================================================"
echo "  RESULT: ${PASS} passed, ${FAIL} failed, ${WARN} warnings"
echo " ============================================================"
echo ""

if [[ "$FAIL" -gt 0 ]]; then
    exit 1
fi
echo "  Preflight checks passed."
exit 0
