#!/usr/bin/env bash
# Bring up a full test environment: real HashiCorp Vault, Postgres with a
# synchronous standby, and every service in its own container on segmented
# networks.
#
# This exists to test what unit tests cannot:
#
#   - That Vault, not the code, enforces the capability split. Each service
#     authenticates with its own AppRole bound to a policy granting exactly one
#     key path, so hmacsvc asking for the DEK is refused by Vault rather than
#     by our own good manners.
#   - That the segmentation in section 13 actually holds. The gateway is not on
#     the data or secrets networks, so it cannot reach Postgres or Vault at all.
#   - That the services come up in the right order against real dependencies.
#
# Docker Compose is not installed on this machine, so this is plain docker.
#
#   ./deploy/testenv/up.sh        bring it up
#   ./deploy/testenv/verify.sh    run the checks
#   ./deploy/testenv/reseed.sh    after a stop/start: put Vault's keys, policies and roles back
#   ./deploy/testenv/down.sh      tear it down
#
# WHAT THIS DOES NOT MODEL
#
# Vault runs in dev mode: in-memory storage, auto-unseal, a known root token.
# That deliberately sidesteps section 14's open decision — Shamir custodians
# versus Transit auto-unseal — because the unseal ceremony is a human process a
# script cannot rehearse. Everything downstream of "Vault is unsealed and
# serving" is real; the unseal is not.
#
# Credentials are files: each service mounts its own credential volume, and an
# inline credential is refused by default (deploy/testenv/secrets.sh lists them).
#
# Every link between services is https with the certificate and host name
# verified, as Artio requires of its own links: a CA made fresh by this script
# signs a certificate per service (deploy/testenv/tls.sh). The gateway's own
# listener, which the scripts call from the host, stays plain http
# (-dev-allow-plaintext) on 127.0.0.1.

set -euo pipefail
cd "$(dirname "$0")/../.."

ROOT_TOKEN="${ROOT_TOKEN:-root-token-for-testing-only}"
PG_PASS="${PG_PASS:-dev}"
GATEWAY_PORT="${GATEWAY_PORT:-18500}"
VAULT_PORT="${VAULT_PORT:-18200}"
ADMIN_PORT="${ADMIN_PORT:-19464}"
PARTITIONS="${PARTITIONS:-8}"
STATE=".testenv"

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()  { printf '   %s\n' "$*"; }

./deploy/testenv/down.sh >/dev/null 2>&1 || true
mkdir -p "$STATE" && chmod 700 "$STATE"

# ---------------------------------------------------------------- networks --
say "networks"
for n in tok-edge tok-app tok-data tok-secrets; do
  docker network create "$n" >/dev/null; ok "$n"
done

# --------------------------------------------------------------------- tls --
say "tls"
# shellcheck source=deploy/testenv/tls.sh
. ./deploy/testenv/tls.sh
tls_init
ok "estate CA and certificates for: $TLS_HOSTS (volume tok-tls)"

# ------------------------------------------------------------------- vault --
say "vault"
docker run -d --name tok-vault --network tok-secrets --cap-add IPC_LOCK \
  -e VAULT_DEV_ROOT_TOKEN_ID="$ROOT_TOKEN" \
  -e VAULT_DEV_LISTEN_ADDRESS=127.0.0.1:8210 \
  -v tok-tls:/etc/tok-tls:ro \
  -p "127.0.0.1:${VAULT_PORT}:8200" hashicorp/vault:latest \
  server -dev -config="$TLS_DIR/vault.hcl" >/dev/null

v() { docker exec -e VAULT_ADDR="$VAULT_CLI_ADDR" -e VAULT_TOKEN="$ROOT_TOKEN" tok-vault "$@"; }
for _ in $(seq 1 60); do v vault status >/dev/null 2>&1 && break; sleep 1; done
ok "unsealed and serving (dev mode — see the header)"

# Key material generated here, so a leaked copy of this script is not a leaked
# key. One version of each: a KV version IS a key generation, so k2 does not
# exist until a rotation creates it — which is what rotate.sh does.
# Kept in the state directory (mode 600) as well, so reseed.sh can put the
# same keys back after the dev-mode Vault — in-memory by design — restarts;
# without them a restart would orphan every token and DEK issued before it.
K_INDEX_KEY="$(openssl rand -hex 32)"; DEK_KEY="$(openssl rand -hex 32)"
printf 'K_INDEX_KEY=%s\nDEK_KEY=%s\n' "$K_INDEX_KEY" "$DEK_KEY" > "$STATE/keys.env"; chmod 600 "$STATE/keys.env"
v vault kv put secret/tokenization/k_index key="$K_INDEX_KEY" >/dev/null
v vault kv put secret/tokenization/dek     key="$DEK_KEY" >/dev/null
ok "k_index v1 and dek v1 written to KV v2 (and to $STATE/keys.env for reseed.sh)"

# The capability split as Vault policy. This is what the code cannot do for
# itself: section 4 requires that the two services be unable to hold each
# other's key, and here Vault refuses rather than the process declining to ask.
v sh -c 'printf "%s\n" \
  "path \"secret/data/tokenization/k_index\" { capabilities = [\"read\"] }" \
  "path \"secret/metadata/tokenization/k_index\" { capabilities = [\"read\"] }" \
  > /tmp/h.hcl && vault policy write tok-hmac /tmp/h.hcl' >/dev/null
v sh -c 'printf "%s\n" \
  "path \"secret/data/tokenization/dek\" { capabilities = [\"read\"] }" \
  "path \"secret/metadata/tokenization/dek\" { capabilities = [\"read\"] }" \
  > /tmp/v.hcl && vault policy write tok-vault /tmp/v.hcl' >/dev/null
# The rotation tool is the documented exception — section 10 says the recompute
# needs both keys at once. It is the only identity granted both.
v sh -c 'printf "%s\n" \
  "path \"secret/data/tokenization/*\" { capabilities = [\"read\"] }" \
  "path \"secret/metadata/tokenization/*\" { capabilities = [\"read\"] }" \
  > /tmp/r.hcl && vault policy write tok-rotate /tmp/r.hcl' >/dev/null
ok "policies: tok-hmac=k_index, tok-vault=dek, tok-rotate=both"

v vault auth enable approle >/dev/null 2>&1 || true
: > "$STATE/approle.env"; chmod 600 "$STATE/approle.env"
for role in hmac vault rotate; do
  v vault write "auth/approle/role/tok-$role" \
    token_policies="tok-$role" token_ttl=1h token_max_ttl=4h >/dev/null
  rid=$(v vault read -field=role_id "auth/approle/role/tok-$role/role-id" | tr -d '\r')
  sid=$(v vault write -f -field=secret_id "auth/approle/role/tok-$role/secret-id" | tr -d '\r')
  U=$(echo "$role" | tr '[:lower:]' '[:upper:]')
  printf '%s_RID=%s\n%s_SID=%s\n' "$U" "$rid" "$U" "$sid" >> "$STATE/approle.env"
done
printf 'ROOT_TOKEN=%s\nGATEWAY_PORT=%s\nVAULT_PORT=%s\nPARTITIONS=%s\nPG_PASS=%s\n' \
  "$ROOT_TOKEN" "$GATEWAY_PORT" "$VAULT_PORT" "$PARTITIONS" "$PG_PASS" >> "$STATE/approle.env"
# shellcheck disable=SC1090 # approle.env is written just above at run time, so there is no file to follow
. "$STATE/approle.env"
# shellcheck source=deploy/testenv/secrets.sh
. ./deploy/testenv/secrets.sh
ok "AppRoles issued, one identity per service"

# ---------------------------------------------------------------- postgres --
say "postgres"
docker run -d --name tok-pg --network tok-data \
  -e POSTGRES_PASSWORD="$PG_PASS" -e POSTGRES_DB=tokenization postgres:17-alpine \
  -c wal_level=replica -c max_wal_senders=8 -c max_connections=100 \
  -c max_worker_processes=8 -c max_locks_per_transaction=64 \
  -c max_prepared_transactions=0 -c hot_standby=on \
  -c synchronous_commit=remote_apply -c wal_log_hints=on >/dev/null
for _ in $(seq 1 60); do docker exec tok-pg pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null && break; sleep 1; done

docker exec tok-pg sh -c \
  "echo 'host replication all all scram-sha-256' >> /var/lib/postgresql/data/pg_hba.conf"
docker exec tok-pg psql -U postgres -q -c "SELECT pg_reload_conf();" >/dev/null

docker volume create tok-standby >/dev/null
docker run --rm --network tok-data -e PGPASSWORD="$PG_PASS" -v tok-standby:/data \
  postgres:17-alpine sh -c "rm -rf /data/* &&
    pg_basebackup -h tok-pg -U postgres -D /data -Fp -Xs -R -S standby1 -C >/dev/null &&
    echo \"primary_conninfo = 'host=tok-pg user=postgres password=$PG_PASS application_name=standby1'\" \
      >> /data/postgresql.auto.conf" >/dev/null
docker run --rm -v tok-standby:/d postgres:17-alpine \
  sh -c 'chown -R postgres:postgres /d && chmod 0700 /d' >/dev/null
# wal_log_hints on both nodes, and this is not optional.
#
# pg_rewind needs either wal_log_hints or data checksums, and it needs them to
# have been on *while the node was running* — turning it on afterwards does not
# help. Without it, failing back means re-cloning the old primary from scratch:
# minutes become hours at 95 GB, during a recovery window. It costs a small
# amount of extra WAL in steady state, which is the cheapest insurance in this
# whole configuration.
# Identical parameters on both nodes, and this is not cosmetic.
#
# A standby aborts recovery if max_connections, max_worker_processes,
# max_locks_per_transaction, max_prepared_transactions or max_wal_senders is
# lower than its primary's. After a failover the roles swap, so a DR node
# configured "small enough for DR" cannot be followed back by the old primary:
# failback dies with "recovery aborted because of insufficient parameter
# settings", after the rewind has already succeeded and at the point where the
# operator believes the hard part is over.
#
# The rule is that both nodes carry the same settings, because either may end up
# being the primary.
docker run -d --name tok-pg-standby --network tok-data --user postgres \
  -v tok-standby:/var/lib/postgresql/data postgres:17-alpine \
  postgres -c hot_standby=on -c wal_log_hints=on \
  -c max_wal_senders=8 -c max_connections=100 \
  -c max_worker_processes=8 -c max_locks_per_transaction=64 \
  -c max_prepared_transactions=0 >/dev/null
for _ in $(seq 1 60); do docker exec tok-pg-standby pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null && break; sleep 1; done

# Only now is it safe to demand a synchronous standby: set it earlier and every
# commit blocks, including the ones pg_basebackup needs.
docker exec tok-pg psql -U postgres -q \
  -c "ALTER SYSTEM SET synchronous_standby_names = 'standby1';" \
  -c "SELECT pg_reload_conf();" >/dev/null
sleep 2
ok "replication: $(docker exec tok-pg psql -U postgres -tA -c \
    "SELECT application_name||' '||state||' '||sync_state FROM pg_stat_replication;")"

say "schema"
# The repository's Go tools run in the Go image, as shardinit does below, so
# this environment needs Docker and nothing else on the machine (the platform
# demo's container image carries no Go). One module cache serves all three.
docker volume create tok-gomod >/dev/null
gorun() { docker run --rm -v "$PWD":/src -w /src -v tok-gomod:/go/pkg/mod "$@"; }
gorun golang:1.26-alpine go run ./core/cmd/schemagen -partitions "$PARTITIONS" \
  | docker exec -i tok-pg psql -U postgres -d tokenization -q -v ON_ERROR_STOP=1
gorun golang:1.26-alpine go run ./core/cmd/schemagen -partitions "$PARTITIONS" -suffix _v2 \
  | docker exec -i tok-pg psql -U postgres -d tokenization -q -v ON_ERROR_STOP=1
docker exec tok-pg psql -U postgres -d tokenization -q -c "DROP TABLE delta_watermark_v2;"
ok "$PARTITIONS partitions, both generations"

# ------------------------------------------------------------------ state ---
say "state volumes"
docker volume create tok-run >/dev/null
docker volume create tok-shards >/dev/null
docker volume create tok-conf >/dev/null

gorun -v tok-shards:/shards golang:1.26-alpine \
  go run ./core/cmd/shardinit -dir /shards -partitions "$PARTITIONS" | sed 's/^/   /'

cat > "$STATE/vault-principals.json" <<'EOF'
{
  "tokenize-service-store-credential-01": {
    "Name": "tokenize-svc", "Capabilities": ["vault:store"], "MaxRows": 100000
  },
  "gateway-to-vault-credential-000001": {
    "Name": "gateway",
    "Capabilities": ["vault:fetch", "vault:fetch:bulk", "vault:attributes", "vault:attributes:bin",
                     "vault:reveal-state", "vault:export:grant-approvals"],
    "MaxRows": 1000, "MaxRowsBulk": 1000000, "CDEAttested": true
  },
  "vault-export-credential-00000001": {
    "Name": "batch-exporter",
    "Capabilities": ["vault:fetch:bulk"],
    "MaxRows": 1000000, "CDEAttested": true
  }
}
EOF
cat > "$STATE/gw-principals.json" <<'EOF'
{
  "checkout-app-credential-0000000001": {
    "name": "checkout", "capabilities": ["api:lookup", "api:tokenize"],
    "max_rows": 100, "rate_per_second": 1000, "burst": 1000
  },
  "settlement-credential-00000000001": {
    "name": "settlement", "capabilities": ["api:detokenize"],
    "max_rows": 10, "rate_per_second": 100, "burst": 100, "cde_attested": true
  },
  "display-app-credential-000000001": {
    "name": "display-app", "capabilities": ["api:attributes"],
    "max_rows": 100, "rate_per_second": 100, "burst": 100
  },
  "source-loader-credential-0000001": {
    "name": "source-loader", "capabilities": ["api:batch-tokenize"],
    "max_rows": 10000, "rate_per_second": 1000000, "burst": 1000000
  }
}
EOF
# Authorised reads (POST /v1/reveal/detokenize). A test issuer stands in for
# Artio Orchestra's: its key stays in the state directory, its public half is
# the JWKS the gateway trusts. Mint a token for a principal with
#   go run ./core/cmd/revealtoken -key .testenv/reveal-issuer.pem \
#     -iss https://testenv.artio.local/identity -aud artio-custody -sub etl/reveal-demo
# Two grants: a working one, and a capped one whose ceiling a test can spend.
# The working one names two approvers, so it can also export above 10,000 rows
# through POST /v1/reveal/export once a recipient key is added to its
# "recipients" (an export is sealed only to a key its grant names). The grant
# counters live in vaultsvc's database, behind vault:reveal-state, which the
# gateway's vault principal holds; it also holds
# vault:fetch:bulk with MaxRowsBulk for that call, and keeps MaxRows 1000 for
# the fetches behind /v1/reveal/detokenize. vault:export:grant-approvals lets
# it pass the grant's approved_by as the export's approvals; any other
# principal's exports above 10,000 rows need approval records
# (POST /v1/export/approvals) made by approvers with vault:export:approve.
gorun golang:1.26-alpine go run ./core/cmd/revealtoken -keygen \
  -key "$STATE/reveal-issuer.pem" -jwks "$STATE/reveal-jwks.json"
REVEAL_NOT_AFTER=$(date -u -v+7d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ)
cat > "$STATE/reveal-policy.json" <<EOF
{
  "issuers": [{"issuer": "https://testenv.artio.local/identity", "jwks_file": "reveal-jwks.json"}],
  "grants": [
    {"id": "reveal-demo", "principal": "etl/reveal-demo", "purposes": ["chargeback"],
     "columns": ["*"], "classes": ["pci"], "max_rows_per_request": 10000, "max_rows": 100000,
     "window": "24h", "rate_per_second": 100000, "not_after": "$REVEAL_NOT_AFTER", "cde_attested": true,
     "approved_by": ["testenv-approver-a", "testenv-approver-b"]},
    {"id": "reveal-capped", "principal": "etl/reveal-capped", "purposes": ["chargeback"],
     "columns": ["*"], "classes": ["pci"], "max_rows_per_request": 10, "max_rows": 10,
     "window": "24h", "rate_per_second": 1000, "not_after": "$REVEAL_NOT_AFTER", "cde_attested": true}
  ]
}
EOF
cat > "$STATE/gw-upstream.json" <<'EOF'
{ "tokenize": "unused", "vault": "gateway-to-vault-credential-000001" }
EOF

# Config and the socket directory must be readable/writable by the non-root uid
# the scratch images run as.
docker run --rm -v tok-conf:/conf -v "$PWD/$STATE":/src:ro alpine sh -c \
  'cp /src/*.json /conf/ && chown -R 65532:65532 /conf && chmod 600 /conf/*' >/dev/null
docker run --rm -v tok-run:/run/tok -v tok-shards:/shards alpine sh -c \
  'chown -R 65532:65532 /run/tok /shards' >/dev/null
# One credential volume per service, 0400 files; the gateway mounts none.
site_secrets
ok "shards, config, socket and per-service credential volumes prepared"

# ------------------------------------------------------------------ images --
say "images"
for spec in hmacsvc:hmacsvc/cmd/hmacsvc vaultsvc:vaultsvc/cmd/vaultsvc \
            tokenize:tokenizesvc/cmd/tokenize gateway:gateway/cmd/gateway \
            rotate:rotatesvc/cmd/rotate \
            filetokenize:fileio/cmd/filetokenize fileexport:fileio/cmd/fileexport; do
  docker build -q --build-arg SERVICE="${spec#*:}" -t "xogtatech/artio-custody-${spec%%:*}" \
    -f deploy/Dockerfile . >/dev/null
  ok "tok/${spec%%:*}"
done

# ---------------------------------------------------------------- services --
#
# Network membership IS the segmentation. What each container is NOT on matters
# as much as what it is:
#
#   tok-hmac      secrets            no listener at all; Vault and a unix socket
#   tok-vaultsvc  app data secrets   the DEK, the vault table, its callers
#   tok-tokenize  app data           holds no key, so it needs no secrets access
#   tok-gateway   edge app           cannot reach Postgres or Vault, by topology
say "services"

docker run -d --name tok-hmac --network tok-secrets \
  --cap-add IPC_LOCK --ulimit memlock=-1 \
  -v tok-run:/run/tok -v tok-cred-hmac:/run/secrets:ro "${CA_MOUNT[@]}" \
  xogtatech/artio-custody-hmacsvc \
  -socket /run/tok/hmac.sock \
  "${VAULT_LINK[@]}" \
  -vault-role-id "$HMAC_RID" "${HMAC_SECRETS[@]}" \
  -key-version 1 >/dev/null
ok "tok-hmac       [secrets]"

# create → connect → start, not run → connect. A container started with
# `docker run` races its own extra networks: it resolves tok-vault before the
# second `network connect` lands, and dies on a DNS failure.
docker create --name tok-vaultsvc --network tok-app \
  --cap-add IPC_LOCK --ulimit memlock=-1 \
  -v tok-conf:/etc/tok:ro -v tok-cred-vaultsvc:/run/secrets:ro "${TLS_MOUNT[@]}" \
  xogtatech/artio-custody-vaultsvc \
  -addr 0.0.0.0:8443 -admin-addr 0.0.0.0:9464 -tls-cert "$TLS_DIR/tok-vaultsvc.pem" -tls-key "$TLS_DIR/tok-vaultsvc.key" \
  "${VAULT_LINK[@]}" \
  -vault-role-id "$VAULT_RID" "${VAULTSVC_SECRETS[@]}" \
  -principals /etc/tok/vault-principals.json >/dev/null
docker network connect tok-data tok-vaultsvc
docker network connect tok-secrets tok-vaultsvc
docker start tok-vaultsvc >/dev/null
ok "tok-vaultsvc   [app data secrets]"

# A scratch image has no shell to exec into, so readiness is the container
# state plus the log line the service prints once it is listening.
for _ in $(seq 1 30); do
  docker logs tok-vaultsvc 2>&1 | grep -q 'vault service listening' && break
  sleep 1
done

docker create --name tok-tokenize --network tok-app \
  -v tok-run:/run/tok -v tok-shards:/var/lib/tokenization/shards \
  -v tok-cred-tokenize:/run/secrets:ro "${TLS_MOUNT[@]}" \
  xogtatech/artio-custody-tokenize \
  -addr 0.0.0.0:8081 -admin-addr 0.0.0.0:9464 -tls-cert "$TLS_DIR/tok-tokenize.pem" -tls-key "$TLS_DIR/tok-tokenize.key" -client-ca "$TLS_CA" \
  "${TOKENIZE_SECRETS[@]}" \
  -hmac-socket /run/tok/hmac.sock \
  -shard-dir /var/lib/tokenization/shards \
  -partitions "$PARTITIONS" \
  -vault-endpoint https://tok-vaultsvc:8443 -vault-ca "$TLS_CA" >/dev/null
docker network connect tok-data tok-tokenize
docker start tok-tokenize >/dev/null
ok "tok-tokenize   [app data]"

docker create --name tok-gateway --network tok-edge \
  -v tok-conf:/etc/tok:ro "${CA_MOUNT[@]}" "${GATEWAY_CLIENT_MOUNT[@]}" -p "127.0.0.1:${GATEWAY_PORT}:8080" -p "127.0.0.1:${ADMIN_PORT}:9464" \
  xogtatech/artio-custody-gateway \
  -addr 0.0.0.0:8080 -admin-addr 0.0.0.0:9464 \
  -tokenize-upstream https://tok-tokenize:8081 \
  -vault-upstream https://tok-vaultsvc:8443 -upstream-ca "$TLS_CA" "${GATEWAY_CLIENT_CERT[@]}" \
  -principals /etc/tok/gw-principals.json \
  -upstream-credentials /etc/tok/gw-upstream.json \
  -reveal-policy /etc/tok/reveal-policy.json \
  -tokenize-floor 100ms -dev-allow-plaintext >/dev/null
docker network connect tok-app tok-gateway
docker start tok-gateway >/dev/null
ok "tok-gateway    [edge app]"

sleep 6
say "status"
docker ps --filter 'name=tok-' --format '   {{.Names}}\t{{.Status}}' | sort

echo
echo "Vault    https://127.0.0.1:${VAULT_PORT}  (CA in the tok-tls volume) root token in ${STATE}/approle.env"
echo "Gateway  http://127.0.0.1:${GATEWAY_PORT}"
echo "Admin    http://127.0.0.1:${ADMIN_PORT}/metrics  /live  /ready   (gateway; the others are on :9464 inside tok-app)"
echo
echo "Next: ./deploy/testenv/verify.sh"
