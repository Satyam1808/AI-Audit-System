#!/usr/bin/env bash
# ============================================================================
#  AI System Audit Platform — Automated Ubuntu 22.04/24.04 LTS Installer
#  Installs Docker CE, Nginx, UFW, Noto Unicode PDF fonts, shared DooD paths,
#  TLS certificates, systemd units, and generates unique platform secrets.
# ============================================================================
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Please run as root (sudo bash deploy/ubuntu/install.sh)." >&2
    exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALL_DIR="${INSTALL_DIR:-/opt/ai-audit}"
DATA_ROOT="/var/lib/ai-audit"

echo "[1/7] Installing Ubuntu base packages, Nginx, UFW, and Noto Unicode fonts..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
    ca-certificates curl gnupg lsb-release openssl zstd jq ufw nginx \
    fonts-noto-core fonts-noto-extra fonts-dejavu-core fontconfig

echo "[2/7] Installing native Docker Engine (docker-ce + compose plugin)..."
if ! command -v docker >/dev/null 2>&1; then
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg
    # shellcheck disable=SC1091
    source /etc/os-release
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
        > /etc/apt/sources.list.d/docker.list
    apt-get update -qq
    apt-get install -y --no-install-recommends docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
systemctl enable --now docker

echo "[3/8] Preparing DooD scanner workspace, engine data, caches, and rule paths..."
mkdir -p \
    "$DATA_ROOT/engine-data" \
    "$DATA_ROOT/engine-data/uploads" \
    "$DATA_ROOT/engine-data/model_sources" \
    "$DATA_ROOT/engine-data/sample_artifacts" \
    "$DATA_ROOT/scanner-tmp" \
    "$DATA_ROOT/artifacts" \
    "$DATA_ROOT/sources" \
    "$DATA_ROOT/cache/fastembed" \
    "$DATA_ROOT/cache/huggingface" \
    "$DATA_ROOT/cache/tiktoken" \
    "$DATA_ROOT/engagements" \
    "$DATA_ROOT/rules/semgrep" \
    /var/backups/ai-audit \
    /etc/ssl/ai-audit
chmod 1777 "$DATA_ROOT/scanner-tmp"
# Non-root scanner containers (UID 65532) read uploaded models/datasets/sources via ro bind mounts
chmod 755 "$DATA_ROOT" "$DATA_ROOT/engine-data" "$DATA_ROOT/engine-data/uploads" \
    "$DATA_ROOT/engine-data/model_sources" "$DATA_ROOT/engine-data/sample_artifacts" \
    "$DATA_ROOT/artifacts" "$DATA_ROOT/sources" "$DATA_ROOT/rules/semgrep" \
    "$DATA_ROOT/cache" "$DATA_ROOT/cache/fastembed" "$DATA_ROOT/cache/huggingface" "$DATA_ROOT/cache/tiktoken"
chmod 750 "$DATA_ROOT/engagements" /var/backups/ai-audit

if [[ "$REPO_DIR" != "$INSTALL_DIR" ]]; then
    mkdir -p "$INSTALL_DIR"
    cp -a "$REPO_DIR/." "$INSTALL_DIR/"
fi
cd "$INSTALL_DIR"

echo "[4/8] Generating strong deployment secrets in .env (if absent)..."
if [[ ! -f "$INSTALL_DIR/.env" ]]; then
    cp "$INSTALL_DIR/deploy/ubuntu/.env.ubuntu.example" "$INSTALL_DIR/.env"
    PRIMARY_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
    DEFAULT_ORIGINS="${ALLOWED_ORIGINS:-https://localhost${PRIMARY_IP:+,https://${PRIMARY_IP}}}"
    sed -i \
        -e "s|^AUDIT_API_KEY=.*|AUDIT_API_KEY=$(openssl rand -hex 32)|" \
        -e "s|^ENGINE_SERVICE_TOKEN=.*|ENGINE_SERVICE_TOKEN=$(openssl rand -hex 32)|" \
        -e "s|^ENCRYPTION_KEY=.*|ENCRYPTION_KEY=$(openssl rand -hex 32)|" \
        -e "s|^AUTH_TOKEN_SECRET=.*|AUTH_TOKEN_SECRET=$(openssl rand -hex 32)|" \
        -e "s|^AUDIT_ADMIN_PASSWORD=.*|AUDIT_ADMIN_PASSWORD=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24)|" \
        -e "s|^ALLOWED_ORIGINS=.*|ALLOWED_ORIGINS=${DEFAULT_ORIGINS}|" \
        -e "s|^LANGFUSE_PG_PASSWORD=.*|LANGFUSE_PG_PASSWORD=$(openssl rand -hex 24)|" \
        -e "s|^LANGFUSE_NEXTAUTH_SECRET=.*|LANGFUSE_NEXTAUTH_SECRET=$(openssl rand -hex 32)|" \
        -e "s|^LANGFUSE_SALT=.*|LANGFUSE_SALT=$(openssl rand -hex 32)|" \
        "$INSTALL_DIR/.env"
    chmod 600 "$INSTALL_DIR/.env"
    echo "    Generated $INSTALL_DIR/.env (chmod 600). Save AUDIT_ADMIN_PASSWORD securely."
    echo "    ALLOWED_ORIGINS=${DEFAULT_ORIGINS}"
fi

# Initialize durable Fernet vault key for fresh installations (never overwrites existing key)
if [[ ! -f "$DATA_ROOT/engine-data/engine.key" ]]; then
    openssl rand 32 | base64 | tr '+/' '-_' | tr -d '\n' > "$DATA_ROOT/engine-data/engine.key"
    chmod 600 "$DATA_ROOT/engine-data/engine.key"
    echo "    Initialized durable vault key at $DATA_ROOT/engine-data/engine.key (chmod 600)."
fi

echo "[5/8] Configuring Host Nginx TLS 1.3 reverse proxy..."
if [[ ! -f /etc/ssl/ai-audit/fullchain.pem || ! -f /etc/ssl/ai-audit/privkey.pem ]]; then
    openssl req -x509 -nodes -days 365 -newkey rsa:4096 \
        -keyout /etc/ssl/ai-audit/privkey.pem \
        -out /etc/ssl/ai-audit/fullchain.pem \
        -subj "/CN=$(hostname -f 2>/dev/null || hostname)" >/dev/null 2>&1
    chmod 600 /etc/ssl/ai-audit/privkey.pem
    echo "    Generated self-signed TLS cert; replace with organization PKI cert in production."
fi
cp "$INSTALL_DIR/deploy/ubuntu/nginx/ai-audit.conf" /etc/nginx/sites-available/ai-audit.conf
ln -sf /etc/nginx/sites-available/ai-audit.conf /etc/nginx/sites-enabled/ai-audit.conf
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl enable --now nginx
systemctl reload nginx

echo "[6/8] Installing systemd units & UFW + DOCKER-USER firewall..."
cp "$INSTALL_DIR/deploy/ubuntu/systemd/ai-audit-platform.service" /etc/systemd/system/
cp "$INSTALL_DIR/deploy/ubuntu/systemd/ai-audit-backup.service" /etc/systemd/system/
cp "$INSTALL_DIR/deploy/ubuntu/systemd/ai-audit-backup.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable ai-audit-platform.service ai-audit-backup.timer

if [[ "${SKIP_FIREWALL:-false}" != "true" ]]; then
    bash "$INSTALL_DIR/deploy/ubuntu/ufw-docker-rules.sh"
fi

echo "[7/8] Building platform + all 6 modular scanner images & seeding caches..."
docker compose -f docker-compose.yml -f deploy/ubuntu/docker-compose.ubuntu.yml build

# Pre-build all 6 modular scanner images on the host (docker-socket-proxy keeps BUILD=0)
docker build -t ai-audit-llm-redteam:3.2 "$INSTALL_DIR/deploy/scanners/llm-redteam"
docker build -t ai-audit-mcp-a2a:3.2 "$INSTALL_DIR/deploy/scanners/mcp-a2a"
docker build -t ai-audit-ml-adversarial:3.2 "$INSTALL_DIR/deploy/scanners/ml-adversarial"
docker build -t ai-audit-model-forensics:3.2 "$INSTALL_DIR/deploy/scanners/model-forensics"
docker build -t ai-audit-voice-adversarial:3.2 "$INSTALL_DIR/deploy/scanners/voice-adversarial"
docker build -t ai-audit-mlops-prober:3.2 "$INSTALL_DIR/deploy/scanners/mlops-prober"

# Pull pinned SAST & supply-chain scanner images
docker pull semgrep/semgrep:1.102.0
docker pull aquasec/trivy:0.58.2
docker pull zricethezav/gitleaks:v8.22.1

# Pre-create & seed the Trivy vulnerability DB volume (docker-socket-proxy keeps VOLUMES=0)
docker volume create ai-audit-trivy-cache >/dev/null
docker run --rm -v ai-audit-trivy-cache:/cache aquasec/trivy:0.58.2 \
    fs --cache-dir /cache --download-db-only || echo "    [WARN] Trivy DB pre-seed failed; retry with internet access."

echo "[8/8] Starting platform & pre-warming persistent caches..."
systemctl start ai-audit-platform.service
systemctl start ai-audit-backup.timer

# Best-effort warm-up of FastEmbed ONNX & tiktoken caches on persistent host storage
docker exec ai_audit_engine python -c "
import os
cache = os.getenv('AUDIT_MODELS_DIR', '/var/lib/ai-audit/cache/fastembed')
try:
    from fastembed import TextEmbedding, SparseTextEmbedding
    TextEmbedding(model_name=os.getenv('EMBEDDER_MODEL', 'intfloat/multilingual-e5-large'), cache_dir=cache)
    SparseTextEmbedding(model_name='Qdrant/bm25', cache_dir=cache)
    print('FastEmbed ONNX cache warmed at', cache)
except Exception as exc:
    print('FastEmbed warm-up skipped:', exc)
" || true

echo ""
echo "Installation complete. Access the platform at https://$(hostname -I | awk '{print $1}')"
echo "Admin password is stored in $INSTALL_DIR/.env (AUDIT_ADMIN_PASSWORD)."
echo "Configure your deployed LLM models in the Frontend UI (Models / Providers & Decision Models)."
