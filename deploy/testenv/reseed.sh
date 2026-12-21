#!/usr/bin/env bash
# Put Vault back after the test environment was stopped and started.
#
# The environment's Vault runs in dev mode — in-memory, by design (see up.sh)
# — so `docker stop tok-vault; docker start tok-vault` comes back empty: no
# keys, no policies, no AppRoles, and the three services that log in to it
# exit at startup. Tearing the environment down and up again would also
# discard the token vault's Postgres, and with it every token issued.
#
# This restores exactly what up.sh created, from what up.sh kept in .testenv:
# the same key material, so tokens and DEKs issued before the restart still
# resolve; the same policies; and the same role and secret ids, so the
# services' credentials still work. Then it starts the services again.
#
#   ./deploy/testenv/reseed.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
STATE=".testenv"
[ -f "$STATE/approle.env" ] && [ -f "$STATE/keys.env" ] || {
  echo "reseed: $STATE/approle.env and $STATE/keys.env are needed; run up.sh first" >&2; exit 2; }
# shellcheck disable=SC1090 # approle.env and keys.env are written by up.sh at run time, so there is no file to follow
. "$STATE/approle.env"; . "$STATE/keys.env"

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()  { printf '   %s\n' "$*"; }
v() { docker exec -e VAULT_ADDR=http://127.0.0.1:8210 -e VAULT_TOKEN="$ROOT_TOKEN" tok-vault "$@"; }

say "vault"
docker start tok-vault >/dev/null 2>&1 || true
for _ in $(seq 1 60); do v vault status >/dev/null 2>&1 && break; sleep 1; done
if v vault kv get -field=key secret/tokenization/dek >/dev/null 2>&1; then
  ok "already seeded; nothing to restore"
else
  # Every version, oldest first, so Vault numbers them as before: a rotation
  # (rotate.sh, rotate-dek.sh) appends its new key to K_INDEX_KEYS or DEK_KEYS,
  # and the services were started naming those version numbers.
  for k in ${K_INDEX_KEYS:-$K_INDEX_KEY}; do v vault kv put secret/tokenization/k_index key="$k" >/dev/null; done
  for k in ${DEK_KEYS:-$DEK_KEY}; do v vault kv put secret/tokenization/dek key="$k" >/dev/null; done
  ok "k_index and dek restored, every version (the same keys, so existing tokens and sealed cards still resolve)"
  v sh -c 'printf "%s\n" \
    "path \"secret/data/tokenization/k_index\" { capabilities = [\"read\"] }" \
    "path \"secret/metadata/tokenization/k_index\" { capabilities = [\"read\"] }" \
    > /tmp/h.hcl && vault policy write tok-hmac /tmp/h.hcl' >/dev/null
  v sh -c 'printf "%s\n" \
    "path \"secret/data/tokenization/dek\" { capabilities = [\"read\"] }" \
    "path \"secret/metadata/tokenization/dek\" { capabilities = [\"read\"] }" \
    > /tmp/v.hcl && vault policy write tok-vault /tmp/v.hcl' >/dev/null
  v sh -c 'printf "%s\n" \
    "path \"secret/data/tokenization/*\" { capabilities = [\"read\"] }" \
    "path \"secret/metadata/tokenization/*\" { capabilities = [\"read\"] }" \
    > /tmp/r.hcl && vault policy write tok-rotate /tmp/r.hcl' >/dev/null
  v vault auth enable approle >/dev/null 2>&1 || true
  for role in hmac vault rotate; do
    U=$(echo "$role" | tr '[:lower:]' '[:upper:]')
    rid=$(eval "echo \"\$${U}_RID\""); sid=$(eval "echo \"\$${U}_SID\"")
    v vault write "auth/approle/role/tok-$role" token_policies="tok-$role" token_ttl=1h token_max_ttl=4h >/dev/null
    v vault write "auth/approle/role/tok-$role/role-id" role_id="$rid" >/dev/null
    v vault write "auth/approle/role/tok-$role/custom-secret-id" secret_id="$sid" >/dev/null
  done
  ok "policies and AppRoles restored with the ids the services hold"
fi

say "services"
docker start tok-pg tok-pg-standby >/dev/null 2>&1 || true
for _ in $(seq 1 60); do docker exec tok-pg pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null && break; sleep 1; done
# The token vault refuses to start unless synchronous replication is being
# enforced, so the standby must be streaming before the services come up,
# or tokenize exits at once and the gateway stands in front of nothing.
for _ in $(seq 1 60); do
  [ "$(docker exec tok-pg psql -U postgres -tAc "select count(*) from pg_stat_replication where state = 'streaming'" 2>/dev/null | tr -d '[:space:]')" != "0" ] && \
  [ -n "$(docker exec tok-pg psql -U postgres -tAc "select count(*) from pg_stat_replication where state = 'streaming'" 2>/dev/null | tr -d '[:space:]')" ] && break
  sleep 1
done
for c in tok-hmac tok-vaultsvc tok-tokenize tok-gateway; do
  docker start "$c" >/dev/null 2>&1 || true
done
for _ in $(seq 1 30); do
  [ "$(docker inspect -f '{{.State.Running}}' tok-tokenize 2>/dev/null)" = true ] && \
  curl -sf "http://127.0.0.1:${GATEWAY_PORT}/health" >/dev/null 2>&1 && break
  sleep 2
done
# docker trims leading whitespace from --format output; indent here, and a
# quiet estate is not a failure under pipefail.
docker ps --format '{{.Names}}\t{{.Status}}' | { grep '^tok-' || true; } | sort | sed 's/^/   /'
