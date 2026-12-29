#!/usr/bin/env bash
# ============================================================================
#  AI System Audit Platform — Signed Air-Gapped Offline Bundle Builder
#  Run on an internet-connected Ubuntu staging host to build a compact
#  CPU-first offline bundle (uses auditee's internal Frontend-configured LLMs).
# ============================================================================
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${BUNDLE_VERSION:-v3.2}"
OUT_DIR="${1:-$REPO_DIR/dist/ai-audit-offline-$VERSION}"

mkdir -p "$OUT_DIR"/{images,databases,lightweight-assets}

echo "[1/5] Building platform & all 7 modular scanner images..."
cd "$REPO_DIR"
docker compose -f docker-compose.yml -f deploy/ubuntu/docker-compose.ubuntu.yml build

docker build -t ai-audit-llm-redteam:3.2 deploy/scanners/llm-redteam
docker build -t ai-audit-playwright-worker:v1.49.0 deploy/scanners/playwright-worker
docker build -t ai-audit-mcp-a2a:3.2 deploy/scanners/mcp-a2a
docker build -t ai-audit-ml-adversarial:3.2 deploy/scanners/ml-adversarial
docker build -t ai-audit-model-forensics:3.2 deploy/scanners/model-forensics
docker build -t ai-audit-voice-adversarial:3.2 deploy/scanners/voice-adversarial
docker build -t ai-audit-mlops-prober:3.2 deploy/scanners/mlops-prober

echo "[2/5] Pulling pinned infrastructure & SAST images..."
INFRA_IMAGES=(
    mongo:7.0.16
    redis:7.4-alpine
    qdrant/qdrant:v1.13.4
    tecnativa/docker-socket-proxy:0.3
    semgrep/semgrep:1.102.0
    aquasec/trivy:0.58.2
    zricethezav/gitleaks:v8.22.1
    langfuse/langfuse:2
    postgres:16-alpine
)
for img in "${INFRA_IMAGES[@]}"; do
    docker pull "$img"
done

echo "[3/5] Exporting compressed image archives (zstd)..."
docker save \
    mongo:7.0.16 redis:7.4-alpine qdrant/qdrant:v1.13.4 tecnativa/docker-socket-proxy:0.3 \
    ai-audit-playwright-worker:v1.49.0 \
    | zstd -T0 -9 -o "$OUT_DIR/images/core-platform.tar.zst"

docker save \
    ai-audit-llm-redteam:3.2 ai-audit-mcp-a2a:3.2 \
    | zstd -T0 -9 -o "$OUT_DIR/images/scanners-llm-agent.tar.zst"

docker save \
    ai-audit-ml-adversarial:3.2 ai-audit-model-forensics:3.2 ai-audit-voice-adversarial:3.2 \
    | zstd -T0 -9 -o "$OUT_DIR/images/scanners-ml-cv-voice.tar.zst"

docker save \
    semgrep/semgrep:1.102.0 aquasec/trivy:0.58.2 zricethezav/gitleaks:v8.22.1 ai-audit-mlops-prober:3.2 \
    | zstd -T0 -9 -o "$OUT_DIR/images/scanners-mlops-sast.tar.zst"

docker save langfuse/langfuse:2 postgres:16-alpine \
    | zstd -T0 -9 -o "$OUT_DIR/images/observability-lite.tar.zst"

echo "[4/5] Seeding offline Trivy vulnerability DB..."
docker volume create ai-audit-trivy-cache >/dev/null
docker run --rm -v ai-audit-trivy-cache:/cache aquasec/trivy:0.58.2 \
    fs --cache-dir /cache --download-db-only
docker run --rm -v ai-audit-trivy-cache:/cache -v "$OUT_DIR/databases:/out" alpine:3.20 \
    sh -c "tar czf /out/trivy-cache.tar.gz -C /cache ."

echo "[5/5] Computing SHA256SUMS manifest..."
(
    cd "$OUT_DIR"
    find . -type f ! -name "SHA256SUMS*" -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
    if [[ -n "${GPG_SIGN_KEY:-}" ]]; then
        gpg --batch --yes --local-user "$GPG_SIGN_KEY" --armor --detach-sign --output SHA256SUMS.sig SHA256SUMS
    fi
)

echo "Offline bundle ready at: $OUT_DIR"
