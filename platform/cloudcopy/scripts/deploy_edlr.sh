#!/usr/bin/env bash
# =============================================================================
# deploy_edlr.sh — Deploy adls-copy to EDLR edge nodes
# =============================================================================
# Copies the linux-amd64 binary to one or more EDLR edge nodes,
# sets up the Vault AppRole credentials, and verifies the install.
#
# Usage:
#   ./scripts/deploy_edlr.sh edge01.edlr.internal
#   ./scripts/deploy_edlr.sh edge01 edge02          # multiple nodes
#   DRY_RUN=true ./scripts/deploy_edlr.sh edge01    # preview only
#
# Requirements:
#   - SSH access to edge nodes (key-based, no password)
#   - cloudcopy-linux-amd64 binary in dist/
#   - VAULT_ADDR, VAULT_TOKEN set for AppRole provisioning
# =============================================================================
set -euo pipefail

GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'
RED='\033[0;31m'; RESET='\033[0m'
log()  { echo -e "${CYAN}[deploy]${RESET}  $*"; }
ok()   { echo -e "${GREEN}[deploy]${RESET}  $*"; }
warn() { echo -e "${YELLOW}[deploy]${RESET}  $*"; }
err()  { echo -e "${RED}[deploy]${RESET}  $*" >&2; exit 1; }

# ── Config ────────────────────────────────────────────────────────────────────
BINARY="dist/cloudcopy-linux-amd64"
INSTALL_PATH="/usr/local/bin/cloudcopy"
LOG_DIR="/var/log/adls-copy"
SSH_USER="${SSH_USER:-$(whoami)}"
VAULT_ADDR="${VAULT_ADDR:-http://vault.internal:8200}"
VAULT_TOKEN="${VAULT_TOKEN:-}"
APPROLE_MOUNT="${APPROLE_MOUNT:-approle}"
DRY_RUN="${DRY_RUN:-false}"

# ── Validate ──────────────────────────────────────────────────────────────────
[[ $# -eq 0 ]] && err "Usage: $0 <edge-node> [edge-node2 ...]"
[[ -f "$BINARY" ]] || err "Binary not found: $BINARY — run 'make linux-amd64' first"

NODES=("$@")

# ── Deploy to each node ───────────────────────────────────────────────────────
deploy_node() {
    local node="$1"
    log "Deploying to $node..."

    if [[ "$DRY_RUN" == "true" ]]; then
        warn "[DRY RUN] Would scp $BINARY → $SSH_USER@$node:$INSTALL_PATH"
        warn "[DRY RUN] Would create $LOG_DIR on $node"
        warn "[DRY RUN] Would verify adls-copy --version on $node"
        return 0
    fi

    # Copy binary
    log "  Copying binary..."
    scp -q "$BINARY" "$SSH_USER@$node:/tmp/adls-copy-new"

    # Install with correct permissions
    ssh "$SSH_USER@$node" bash << REMOTE
set -euo pipefail
sudo install -o root -g root -m 0755 /tmp/adls-copy-new ${INSTALL_PATH}
rm -f /tmp/adls-copy-new
sudo mkdir -p ${LOG_DIR}
sudo chmod 750 ${LOG_DIR}
echo "Binary installed: \$(${INSTALL_PATH} --version)"
REMOTE

    ok "  $node: binary installed"

    # Provision Vault AppRole if VAULT_TOKEN is set
    if [[ -n "$VAULT_TOKEN" ]]; then
        provision_approle "$node"
    else
        warn "  VAULT_TOKEN not set — skipping AppRole provisioning"
        warn "  Set VAULT_ROLE_ID and VAULT_SECRET_ID on the node manually"
    fi

    # Verify
    local version
    version=$(ssh "$SSH_USER@$node" "$INSTALL_PATH --version" 2>&1)
    ok "  $node: $version ✓"
}

provision_approle() {
    local node="$1"
    log "  Provisioning Vault AppRole for $node..."

    local role_name="adls-copy-${node//./-}"

    # Create or update the AppRole
    curl -sf \
        -H "X-Vault-Token: $VAULT_TOKEN" \
        -X POST \
        -d "{\"token_ttl\":\"1h\",\"token_max_ttl\":\"4h\",\"token_policies\":[\"adls-copy\"]}" \
        "$VAULT_ADDR/v1/auth/$APPROLE_MOUNT/role/$role_name" > /dev/null

    # Fetch role_id
    local role_id
    role_id=$(curl -sf \
        -H "X-Vault-Token: $VAULT_TOKEN" \
        "$VAULT_ADDR/v1/auth/$APPROLE_MOUNT/role/$role_name/role-id" \
        | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['role_id'])")

    # Generate secret_id
    local secret_id
    secret_id=$(curl -sf \
        -H "X-Vault-Token: $VAULT_TOKEN" \
        -X POST \
        "$VAULT_ADDR/v1/auth/$APPROLE_MOUNT/role/$role_name/secret-id" \
        | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['secret_id'])")

    # Write credentials to node in a secure temp file
    ssh "$SSH_USER@$node" bash << REMOTE
set -euo pipefail
sudo mkdir -p /etc/adls-copy
# Write role_id (not secret — role_id is not sensitive)
echo "${role_id}" | sudo tee /etc/adls-copy/vault_role_id > /dev/null
sudo chmod 640 /etc/adls-copy/vault_role_id
# Write secret_id (sensitive — restrict to owner only)
echo "${secret_id}" | sudo tee /etc/adls-copy/vault_secret_id > /dev/null
sudo chmod 600 /etc/adls-copy/vault_secret_id
echo "AppRole credentials written to /etc/adls-copy/"
REMOTE

    ok "  $node: AppRole provisioned (role=$role_name)"

    # Clear secret_id from local variables
    secret_id=""
}

# ── Main ──────────────────────────────────────────────────────────────────────
log "adls-copy EDLR deployment"
log "Nodes: ${NODES[*]}"
log "Binary: $BINARY ($(du -sh "$BINARY" | cut -f1))"
log "DRY_RUN: $DRY_RUN"
echo ""

FAILED=0
for node in "${NODES[@]}"; do
    if deploy_node "$node"; then
        ok "$node: deployment complete ✓"
    else
        err "$node: deployment FAILED"
        FAILED=$((FAILED + 1))
    fi
    echo ""
done

if [[ $FAILED -gt 0 ]]; then
    err "$FAILED node(s) failed deployment"
fi

ok "All ${#NODES[@]} node(s) deployed successfully."
echo ""
echo "Example usage on edge node:"
echo "  adls-copy \\"
echo "    --vault-addr        $VAULT_ADDR \\"
echo "    --vault-auth-method approle \\"
echo "    --vault-role-id     \$(cat /etc/adls-copy/vault_role_id) \\"
echo "    --vault-secret-id   \$(cat /etc/adls-copy/vault_secret_id) \\"
echo "    --vault-secret-path secret/data/adls/myaccount \\"
echo "    --storage-account   myaccount \\"
echo "    --container         raw \\"
echo "    --dest-path         /landing \\"
echo "    --source            /data/exports"
