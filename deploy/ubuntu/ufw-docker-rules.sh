#!/usr/bin/env bash
# ============================================================================
#  AI System Audit Platform — UFW + DOCKER-USER Bridge Firewall Hardening
#  Solves Docker bypassing UFW and isolates ephemeral scanner containers
#  (172.29.0.0/16) from platform management services (172.28.0.0/16) and
#  cloud/host metadata endpoints.
# ============================================================================
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Please run as root (sudo bash deploy/ubuntu/ufw-docker-rules.sh)." >&2
    exit 1
fi

ADMIN_CIDR="${ADMIN_CIDR:-10.0.0.0/8}"
AUDITOR_CIDR="${AUDITOR_CIDR:-0.0.0.0/0}"
AIRGAP_MODE="${AIRGAP_MODE:-false}"
EXT_IF="${EXT_IF:-$(ip route show default | awk '/default/ {print $5; exit}')}"

echo "Configuring UFW host policy (EXT_IF=${EXT_IF:-eth0}, AIRGAP_MODE=${AIRGAP_MODE})..."
ufw --force reset
ufw default deny incoming
if [[ "$AIRGAP_MODE" == "true" ]]; then
    ufw default deny outgoing
    ufw allow out on lo
    # Allow outbound strictly to explicitly configured enclave CIDRs (comma-separated)
    IFS=',' read -ra ALLOW_NETS <<< "${AIRGAP_ALLOWED_EGRESS_CIDRS:-}"
    for cidr in "${ALLOW_NETS[@]}"; do
        [[ -n "$cidr" ]] && ufw allow out to "$cidr"
    done
else
    ufw default allow outgoing
fi

ufw allow from "$ADMIN_CIDR" to any port 22 proto tcp comment "SSH Admin"
ufw allow from "$AUDITOR_CIDR" to any port 443 proto tcp comment "HTTPS Audit Dashboard"

AFTER_RULES="/etc/ufw/after.rules"
MARKER="# BEGIN AI-AUDIT DOCKER-USER ISOLATION"
if ! grep -q "$MARKER" "$AFTER_RULES" 2>/dev/null; then
    cat >> "$AFTER_RULES" <<EOF

${MARKER}
*filter
:DOCKER-USER - [0:0]
# Allow established/related return traffic
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
# Drop unsolicited external ingress targeting internal Docker subnets
-A DOCKER-USER -i ${EXT_IF:-eth0} -d 172.28.0.0/16 -j DROP
-A DOCKER-USER -i ${EXT_IF:-eth0} -d 172.29.0.0/16 -j DROP
# Block scanner subnet (172.29.0.0/16) from reaching cloud metadata & platform DB/proxy subnet
-A DOCKER-USER -s 172.29.0.0/16 -d 169.254.169.254/32 -j DROP
-A DOCKER-USER -s 172.29.0.0/16 -d 172.28.0.0/16 -j DROP
-A DOCKER-USER -j RETURN
COMMIT
# END AI-AUDIT DOCKER-USER ISOLATION
EOF
fi

ufw --force enable
ufw reload
echo "UFW and DOCKER-USER isolation rules active."
