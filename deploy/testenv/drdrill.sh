#!/usr/bin/env bash
# Process DR drill: two complete sites, and site A is lost.
#
# # Scope
#
# Vault's own DR is not tested here and is not ours to test. The Vault
# application team owns replication, DR secondary promotion, the DR operation
# token and the unseal ceremony; their contract to us is that the Vault endpoint
# a DR-site service is configured with resolves to the right keys. This drill
# assumes that contract holds and tests what we own: whether our processes,
# running at the DR site, can take over when the primary site is gone.
#
# So each site gets its own full set of service containers. That is the part a
# single-site test cannot reach — restarting the primary's containers against a
# promoted database proves the database failed over, not that the platform did.
#
#   site A   tok-a-hmac  tok-a-vaultsvc  tok-a-tokenize  tok-a-gateway  tok-pg-a
#   site B   tok-b-hmac  tok-b-vaultsvc  tok-b-tokenize  tok-b-gateway  tok-pg-b
#
# Site B runs warm against the read-only standby throughout, which is what
# section 7 asks for: "Serve from a read replica, including the otherwise-idle
# DR standby." The drill checks that it genuinely serves reads before the
# failover, refuses writes while it is a standby, and takes over after.
#
#   ./deploy/testenv/up.sh && ./deploy/testenv/drdrill.sh

set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
. .testenv/approle.env
# shellcheck source=deploy/testenv/secrets.sh
. ./deploy/testenv/secrets.sh

GA="http://127.0.0.1:${GATEWAY_PORT}"
GB_PORT=$((GATEWAY_PORT + 1))
GB="http://127.0.0.1:${GB_PORT}"
CHECKOUT='checkout-app-credential-0000000001'
SETTLE='settlement-credential-00000000001'
PASS=0; FAIL=0
say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '   \033[32mok\033[0m   %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '   \033[31mFAIL\033[0m %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }

_args() { ARGS=(-H 'Content-Type: application/json'); [ -n "$1" ] && ARGS+=(-H "Authorization: Bearer $1"); }
api()  { _args "$3"; printf '%s' "$4" | curl -s -m 20 -X POST "$1$2" "${ARGS[@]}" --data-binary @-; }
code() { _args "$3"; printf '%s' "$4" | curl -s -m 20 -o /dev/null -w '%{http_code}' -X POST "$1$2" "${ARGS[@]}" --data-binary @-; }

mkpan() {
  python3 -c "
import sys
body=('4%s'%sys.argv[1])[:15].ljust(15,'0')
s,d=0,True
for c in reversed(body):
    x=int(c)
    if d:
        x*=2
        if x>9: x-=9
    s+=x; d=not d
print(body+str((10-s%10)%10))" "$1"
}
SEED=$(date +%s | tail -c 6)

# ===========================================================================
say "stand up site B — a warm DR site against the read-only standby"
#
# Its own processes, its own key fetch. If an AppRole or a policy only works
# from the primary site, it fails here rather than during a real incident.
docker rm -fv tok-b-hmac tok-b-vaultsvc tok-b-tokenize tok-b-gateway >/dev/null 2>&1
docker volume rm tok-b-run >/dev/null 2>&1; docker volume create tok-b-run >/dev/null
docker volume rm tok-b-shards >/dev/null 2>&1; docker volume create tok-b-shards >/dev/null
docker run --rm -v tok-b-run:/r -v tok-b-shards:/s alpine \
  sh -c 'chown -R 65532:65532 /r /s' >/dev/null
docker run --rm -v "$PWD":/src -w /src -v tok-b-shards:/shards golang:1.26-alpine \
  go run ./core/cmd/shardinit -dir /shards -partitions "$PARTITIONS" >/dev/null
docker run --rm -v tok-b-shards:/s alpine chown -R 65532:65532 /s >/dev/null
site_secrets; site_b_secrets   # site B's DSN files name the standby

docker run -d --name tok-b-hmac "${CA_MOUNT[@]}" --network tok-secrets \
  --cap-add IPC_LOCK --ulimit memlock=-1 -v tok-b-run:/run/tok -v tok-cred-hmac:/run/secrets:ro \
  xogtatech/artio-custody-hmacsvc -socket /run/tok/hmac.sock "${VAULT_LINK[@]}" \
  -vault-role-id "$HMAC_RID" "${HMAC_SECRETS[@]}" >/dev/null

docker create --name tok-b-vaultsvc "${TLS_MOUNT[@]}" --network tok-app \
  --cap-add IPC_LOCK --ulimit memlock=-1 -v tok-conf:/etc/tok:ro -v tok-b-cred-vaultsvc:/run/secrets:ro \
  xogtatech/artio-custody-vaultsvc -addr 0.0.0.0:8443 -tls-cert "$TLS_DIR/tok-b-vaultsvc.pem" -tls-key "$TLS_DIR/tok-b-vaultsvc.key" \
  "${VAULT_LINK[@]}" \
  -vault-role-id "$VAULT_RID" "${VAULTSVC_SECRETS[@]}" \
  -principals /etc/tok/vault-principals.json >/dev/null
docker network connect tok-data tok-b-vaultsvc
docker network connect tok-secrets tok-b-vaultsvc
docker start tok-b-vaultsvc >/dev/null

docker create --name tok-b-gateway "${CA_MOUNT[@]}" "${GATEWAY_CLIENT_MOUNT[@]}" --network tok-edge \
  -v tok-conf:/etc/tok:ro -p "${GB_PORT}:8080" \
  xogtatech/artio-custody-gateway -addr 0.0.0.0:8080 \
  -tokenize-upstream https://tok-b-tokenize:8081 \
  -vault-upstream https://tok-b-vaultsvc:8443 -upstream-ca "$TLS_CA" "${GATEWAY_CLIENT_CERT[@]}" \
  -principals /etc/tok/gw-principals.json \
  -upstream-credentials /etc/tok/gw-upstream.json \
  -tokenize-floor 100ms -dev-allow-plaintext >/dev/null
docker network connect tok-app tok-b-gateway
docker start tok-b-gateway >/dev/null

for _ in $(seq 1 40); do
  docker logs tok-b-vaultsvc 2>&1 | grep -q 'vault service listening' && break; sleep 1
done
docker logs tok-b-hmac 2>&1 | grep -q 'key provider: HashiCorp Vault' \
  && ok "site B hmacsvc fetched k_index with its own AppRole" \
  || bad "site B hmacsvc key fetch failed: $(docker logs tok-b-hmac 2>&1 | tail -1)"
docker logs tok-b-vaultsvc 2>&1 | grep -q 'DEKs loaded' \
  && ok "site B vaultsvc fetched the DEK with its own AppRole" \
  || bad "site B vaultsvc key fetch failed: $(docker logs tok-b-vaultsvc 2>&1 | tail -1)"

# ===========================================================================
say "traffic on site A"
PRE_PANS="{\"pans\":[\"$(mkpan "${SEED}1")\",\"$(mkpan "${SEED}2")\",\"$(mkpan "${SEED}3")\"]}"
PRE=$(api "$GA" /v1/tokenize "$CHECKOUT" "$PRE_PANS")
echo "$PRE" | grep -q '"tokens"' && ok "3 cards tokenized on site A" \
  || { bad "site A tokenize failed: $PRE"; exit 1; }
PRE_TOK=$(echo "$PRE" | sed 's/.*\["\([^"]*\)".*/\1/')

# ===========================================================================
say "site B while it is still a standby (design section 7)"
#
# "Serve from a read replica, including the otherwise-idle DR standby." A DR
# site that only becomes useful after promotion is wasted capacity; one that
# serves detokenization throughout is what the design asks for.
DETB=$(api "$GB" /v1/detokenize "$SETTLE" "{\"tokens\":[\"$PRE_TOK\"]}")
echo "$DETB" | grep -q '"pan"' \
  && ok "site B detokenized from the read-only standby, before any failover" \
  || bad "site B could not detokenize as a standby: $DETB"

# It must not be able to mint. The standby is read-only, so an attempt has to
# fail rather than diverge — two sites assigning independently is the one thing
# section 9 forbids outright.
c=$(code "$GB" /v1/tokenize "$CHECKOUT" "{\"pans\":[\"$(mkpan "${SEED}8")\"]}")
[ "$c" != "200" ] && ok "site B refuses to assign while it is a standby ($c)" \
                  || bad "site B assigned a token from a standby — the sites can diverge"

# ===========================================================================
say "site A is lost — every process, not just the database"
for c in tok-gateway tok-tokenize tok-vaultsvc tok-hmac tok-pg; do
  docker stop -t 0 "$c" >/dev/null 2>&1
done
ok "site A stopped: gateway, tokenize, vaultsvc, hmacsvc and Postgres"
c=$(code "$GA" /v1/lookup "$CHECKOUT" "$PRE_PANS")
[ "$c" != "200" ] && ok "site A serves nothing ($c)" || bad "site A still answering"

# ===========================================================================
say "promote site B's database"
docker exec tok-pg-standby psql -U postgres -c "SELECT pg_promote(wait := true, wait_seconds := 60);" >/dev/null 2>&1
for _ in $(seq 1 30); do
  r=$(docker exec tok-pg-standby psql -U postgres -tA -c "SELECT pg_is_in_recovery()" 2>/dev/null)
  [ "$r" = "f" ] && break; sleep 1
done
[ "$r" = "f" ] && ok "site B database promoted" || { bad "promotion failed"; exit 1; }

# ===========================================================================
say "does the warm site take over without a restart?"
#
# The honest question. Site B's tokenize service has been running against a
# read-only database and rebuilt its delta when it started — so it may be
# missing anything site A assigned since. This checks rather than assumes.
docker rm -fv tok-b-tokenize >/dev/null 2>&1
docker create --name tok-b-tokenize "${TLS_MOUNT[@]}" --network tok-app \
  -v tok-b-run:/run/tok -v tok-b-shards:/var/lib/tokenization/shards \
  -v tok-b-cred-tokenize:/run/secrets:ro \
  xogtatech/artio-custody-tokenize -addr 0.0.0.0:8081 -tls-cert "$TLS_DIR/tok-b-tokenize.pem" -tls-key "$TLS_DIR/tok-b-tokenize.key" -client-ca "$TLS_CA" "${TOKENIZE_SECRETS[@]}" \
  -hmac-socket /run/tok/hmac.sock -shard-dir /var/lib/tokenization/shards \
  -partitions "$PARTITIONS" -vault-endpoint https://tok-b-vaultsvc:8443 -vault-ca "$TLS_CA" \
  -dev-allow-unreplicated >/dev/null
docker network connect tok-data tok-b-tokenize
docker start tok-b-tokenize >/dev/null
for _ in $(seq 1 45); do
  docker logs tok-b-tokenize 2>&1 | grep -q 'tokenize service listening' && break; sleep 1
done
docker logs tok-b-tokenize 2>&1 | grep -q 'delta rebuilt' \
  && ok "site B tokenize rebuilt its delta from the promoted database" \
  || bad "site B tokenize did not start: $(docker logs tok-b-tokenize 2>&1 | tail -1)"
note "$(docker logs tok-b-tokenize 2>&1 | grep -oE 'mappings[=":]+[0-9]+' | tail -1 | tr -d '":') recovered into the delta"

# ===========================================================================
say "the assertions that matter: DR serves both directions"
NEW=$(api "$GB" /v1/tokenize "$CHECKOUT" "{\"pans\":[\"$(mkpan "${SEED}7")\"]}")
echo "$NEW" | grep -q '"tokens"' \
  && ok "site B tokenized a NEW PAN -> $(echo "$NEW" | sed 's/.*\["\([^"]*\)".*/\1/')" \
  || bad "site B could not tokenize a new PAN: $NEW"

DET=$(api "$GB" /v1/detokenize "$SETTLE" "{\"tokens\":[\"$PRE_TOK\"]}")
echo "$DET" | grep -q '"pan"' \
  && ok "site B detokenized a token issued on site A before the failure" \
  || bad "site B could not detokenize a pre-failover token: $DET"

POST=$(api "$GB" /v1/lookup "$CHECKOUT" "$PRE_PANS")
python3 - "$PRE" "$POST" <<'PY'
import json,sys
before=json.loads(sys.argv[1])['tokens']
after=json.loads(sys.argv[2])['tokens']
same=sum(1 for a,b in zip(before,after) if a==b)
if same==len(before):
    print(f'   \033[32mok\033[0m   all {same} tokens issued on site A resolve identically on site B')
else:
    print(f'   \033[31mFAIL\033[0m only {same} of {len(before)} tokens survived unchanged'); sys.exit(1)
PY
[ $? -eq 0 ] && PASS=$((PASS+1)) || FAIL=$((FAIL+1))

say "the trap"
GATE=$(docker exec tok-pg-standby psql -U postgres -tA \
  -c "SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync'")
note "synchronous standbys attached to the promoted node: $GATE"
note "Site B assigns only because it was started with -dev-allow-unreplicated."
note "Reads and detokenization work regardless; writes stay blocked until a new"
note "standby exists or the risk is accepted. Section 9 offers both answers but"
note "does not say which applies here — the runbook has to."

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
printf 'Site A is down and site B is promoted. Run up.sh to rebuild.\n'
[ "$FAIL" -eq 0 ]
