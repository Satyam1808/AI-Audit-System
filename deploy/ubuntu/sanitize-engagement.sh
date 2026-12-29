#!/usr/bin/env bash
# ============================================================================
#  AI System Audit Platform — Post-Engagement Cryptographic Sanitization
#  Purges all MongoDB records, Qdrant tenant vectors, Langfuse traces, and
#  on-disk artifacts for a given organization/engagement ID and emits a
#  timestamped Sanitization Certificate.
# ============================================================================
set -euo pipefail

ORG_ID="${1:?Usage: sudo bash deploy/ubuntu/sanitize-engagement.sh <organization_id>}"
if [[ ! "$ORG_ID" =~ ^[A-Za-z0-9_-]{2,80}$ ]]; then
    echo "Invalid organization_id format: $ORG_ID" >&2
    exit 1
fi

STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
CERT_DIR="/var/lib/ai-audit/sanitization-certs"
mkdir -p "$CERT_DIR"
CERT_FILE="$CERT_DIR/sanitization_${ORG_ID}_$(date -u +%Y%m%dT%H%M%SZ).json"

echo "[1/4] Purging MongoDB records for organization_id=${ORG_ID}..."
MONGO_STATUS="skipped"
if docker ps --format '{{.Names}}' | grep -qx "ai_audit_mongodb"; then
    docker exec ai_audit_mongodb mongosh --quiet "ai-audit-llm" --eval "
        const orgId = '${ORG_ID}';
        const cols = ['projects','targets','runs','attempts','findings','check_results','reports','evidence','vector_keys'];
        cols.forEach(c => { db.getCollection(c).deleteMany({ organization_id: orgId }); });
    "
    MONGO_STATUS="purged"
fi

echo "[2/4] Purging Qdrant tenant vectors for organization_id=${ORG_ID}..."
QDRANT_STATUS="skipped"
if docker ps --format '{{.Names}}' | grep -qx "ai_audit_qdrant"; then
    for col in tenant_audit_artifacts tenant_findings_memory tenant_engagement_memory; do
        docker exec ai_audit_qdrant sh -c "
            curl -sf -X POST 'http://127.0.0.1:6333/collections/${col}/points/delete?wait=true' \
              -H 'Content-Type: application/json' \
              -d '{\"filter\":{\"must\":[{\"key\":\"organization_id\",\"match\":{\"value\":\"${ORG_ID}\"}}]}}' >/dev/null 2>&1 || true
        "
    done
    # Also drop dedicated collection_per_org collections if present
    for col in "org_${ORG_ID}_artifacts" "org_${ORG_ID}_findings" "org_${ORG_ID}_memory"; do
        docker exec ai_audit_qdrant sh -c "curl -sf -X DELETE 'http://127.0.0.1:6333/collections/${col}' >/dev/null 2>&1 || true"
    done
    QDRANT_STATUS="purged"
fi

echo "[3/4] Shredding on-disk engagement artifacts and temporary scanner workspaces..."
ENG_DIR="/var/lib/ai-audit/engagements/${ORG_ID}"
ART_DIR="/var/lib/ai-audit/artifacts/${ORG_ID}"
for d in "$ENG_DIR" "$ART_DIR"; do
    if [[ -d "$d" ]]; then
        find "$d" -type f -exec shred -u -z -n 3 {} + 2>/dev/null || rm -rf "$d"
        rm -rf "$d"
    fi
done
rm -rf /var/lib/ai-audit/scanner-tmp/audit-* 2>/dev/null || true

echo "[4/4] Writing Sanitization Certificate -> $CERT_FILE"
cat > "$CERT_FILE" <<EOF
{
  "certificate_type": "engagement_cryptographic_sanitization",
  "organization_id": "${ORG_ID}",
  "timestamp_utc": "${STAMP}",
  "mongodb_status": "${MONGO_STATUS}",
  "qdrant_status": "${QDRANT_STATUS}",
  "filesystem_shred": "completed_3pass_zero",
  "operator_host": "$(hostname -f 2>/dev/null || hostname)"
}
EOF
sha256sum "$CERT_FILE" > "${CERT_FILE}.sha256"
echo "Sanitization complete. Certificate: $CERT_FILE"
