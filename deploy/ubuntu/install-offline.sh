#!/usr/bin/env bash
# ============================================================================
#  AI System Audit Platform — Air-Gapped Enclave Ubuntu Installer
#  Verifies SHA256SUMS (+ optional GPG signature), loads offline Docker images,
#  seeds Trivy DB & offline Semgrep rules, and enforces zero-egress air-gap mode.
# ============================================================================
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Please run as root (sudo bash deploy/ubuntu/install-offline.sh <bundle_dir>)." >&2
    exit 1
fi

BUNDLE_DIR="${1:?Usage: install-offline.sh <path-to-offline-bundle>}"
INSTALL_DIR="${INSTALL_DIR:-/opt/ai-audit}"
DATA_ROOT="/var/lib/ai-audit"

echo "[1/5] Verifying offline bundle cryptographic integrity..."
(
    cd "$BUNDLE_DIR"
    if [[ -f SHA256SUMS.sig ]]; then
        gpg --verify SHA256SUMS.sig SHA256SUMS
    fi
    sha256sum -c SHA256SUMS
)

echo "[2/5] Loading pinned Docker images from zstd tarballs..."
for archive in "$BUNDLE_DIR"/images/*.tar.zst; do
    [[ -f "$archive" ]] || continue
    echo "    Loading $(basename "$archive")..."
    zstd -dc "$archive" | docker load
done

echo "[3/5] Restoring offline Trivy DB & Semgrep local rulepacks..."
mkdir -p "$DATA_ROOT"/{scanner-tmp,artifacts,engagements,rules/semgrep}
chmod 1777 "$DATA_ROOT/scanner-tmp"

if [[ -f "$BUNDLE_DIR/databases/trivy-cache.tar.gz" ]]; then
    docker volume create ai-audit-trivy-cache >/dev/null
    docker run --rm -v ai-audit-trivy-cache:/cache -v "$BUNDLE_DIR/databases:/in:ro" \
        semgrep/semgrep:1.102.0 sh -c "tar xzf /in/trivy-cache.tar.gz -C /cache" || true
fi
if [[ -f "$BUNDLE_DIR/databases/semgrep-rules.tar.zst" ]]; then
    zstd -dc "$BUNDLE_DIR/databases/semgrep-rules.tar.zst" | tar xf - -C "$DATA_ROOT/rules/semgrep"
fi

echo "[4/5] Enforcing AUDIT_AIRGAP_MODE=true in $INSTALL_DIR/.env..."
if [[ -f "$INSTALL_DIR/.env" ]]; then
    if grep -q "^AUDIT_AIRGAP_MODE=" "$INSTALL_DIR/.env"; then
        sed -i "s|^AUDIT_AIRGAP_MODE=.*|AUDIT_AIRGAP_MODE=true|" "$INSTALL_DIR/.env"
    else
        echo "AUDIT_AIRGAP_MODE=true" >> "$INSTALL_DIR/.env"
    fi
fi

echo "[5/5] Applying zero-egress firewall rules..."
AIRGAP_MODE=true bash "$INSTALL_DIR/deploy/ubuntu/ufw-docker-rules.sh"

echo "Air-gapped installation complete. Start with: sudo systemctl enable --now ai-audit-platform.service"
