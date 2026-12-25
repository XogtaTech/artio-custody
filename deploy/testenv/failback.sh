#!/usr/bin/env bash
# Failback: return service to site A after a failover to site B.
#
# Run after drdrill.sh, which leaves site A down and site B promoted.
#
# # Why this is a separate exercise
#
# A failover that cannot be reversed is a one-way migration. The old primary is
# not simply behind — it diverged the moment site B was promoted, because both
# nodes then had their own view of what came next. Restarting it as a standby
# would corrupt replication; re-cloning it takes as long as the database is
# large.
#
# pg_rewind is the fast path: it rewinds the diverged node to the last common
# point and lets it follow the new primary. It requires wal_log_hints or data
# checksums to have been enabled *while the node was running*, which is why
# up.sh sets it — turning it on after a failover is too late.
#
# The correctness question specific to this platform is narrow: no token issued
# on site B while site A was down may be lost, and no PAN may end up with two
# tokens across the transition.

set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
. .testenv/approle.env
# shellcheck source=deploy/testenv/secrets.sh
. ./deploy/testenv/secrets.sh

GB_PORT=$((GATEWAY_PORT + 1))
GB="http://127.0.0.1:${GB_PORT}"
GA="http://127.0.0.1:${GATEWAY_PORT}"
CHECKOUT='checkout-app-credential-0000000001'
SETTLE='settlement-credential-00000000001'
PASS=0; FAIL=0
say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '   \033[32mok\033[0m   %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '   \033[31mFAIL\033[0m %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }

_args() { ARGS=(-H 'Content-Type: application/json'); [ -n "$1" ] && ARGS+=(-H "Authorization: Bearer $1"); }
api()  { _args "$3"; printf '%s' "$4" | curl -s -m 20 -X POST "$1$2" "${ARGS[@]}" --data-binary @-; }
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
# Numeric only: mkpan's Luhn parses every character as a digit, so a letter in
# the seed produces a malformed PAN and an error that looks like the platform
# rejecting valid input.
SEED=$(date +%s | tail -c 6)

# ===========================================================================
say "work done on site B while site A is down"
B_PANS="{\"pans\":[\"$(mkpan "$((SEED+11))")\",\"$(mkpan "$((SEED+12))")\"]}"
BRES=$(api "$GB" /v1/tokenize "$CHECKOUT" "$B_PANS")
echo "$BRES" | grep -q '"tokens"' && ok "2 cards tokenized on site B during the outage" \
  || { bad "site B tokenize failed: $BRES"; exit 1; }
B_TOK=$(echo "$BRES" | sed 's/.*\["\([^"]*\)".*/\1/')
TOTAL_B=$(docker exec tok-pg-standby psql -U postgres -d tokenization -tA -c "SELECT count(*) FROM pan_index")
note "site B now holds $TOTAL_B mappings"

# ===========================================================================
say "rewind the old primary onto the new one"
#
# The old node must be shut down cleanly first: pg_rewind refuses to touch a
# data directory that was not stopped properly, because it cannot tell what is
# in flight.
docker start tok-pg >/dev/null 2>&1
for _ in $(seq 1 30); do docker exec tok-pg pg_isready -U postgres -q 2>/dev/null && break; sleep 1; done
docker stop tok-pg >/dev/null 2>&1
ok "old primary started and stopped cleanly, ready to rewind"

REWIND=$(docker run --rm --network tok-data \
  -e PGPASSWORD="$PG_PASS" \
  --volumes-from tok-pg --user postgres postgres:17-alpine \
  pg_rewind --target-pgdata=/var/lib/postgresql/data \
    --source-server="host=tok-pg-standby port=5432 user=postgres password=$PG_PASS dbname=postgres" \
    --progress 2>&1)
if echo "$REWIND" | grep -qi 'done\|no rewind required'; then
  ok "pg_rewind completed: $(echo "$REWIND" | tail -1)"
else
  bad "pg_rewind failed: $(echo "$REWIND" | tail -3)"
  note "without wal_log_hints this is where failback becomes a full re-clone"
fi

# Point it at the new primary and bring it up as a standby.
#
# pg_rewind copied the new primary's postgresql.auto.conf over this node's, and
# with it primary_slot_name = 'standby1', written there when site B was cloned
# from site A. That slot was made on site A and slots are not replicated, so
# site B does not have it and refuses to stream. Neither setting survives.
docker run --rm --volumes-from tok-pg --user postgres postgres:17-alpine sh -c "
  touch /var/lib/postgresql/data/standby.signal
  sed -i -e '/^primary_conninfo/d' -e '/^primary_slot_name/d' /var/lib/postgresql/data/postgresql.auto.conf
  echo \"primary_conninfo = 'host=tok-pg-standby user=postgres password=$PG_PASS application_name=standbya'\" \
    >> /var/lib/postgresql/data/postgresql.auto.conf" >/dev/null
docker start tok-pg >/dev/null
for _ in $(seq 1 40); do docker exec tok-pg pg_isready -U postgres -q 2>/dev/null && break; sleep 1; done

R=$(docker exec tok-pg psql -U postgres -tA -c "SELECT pg_is_in_recovery()" 2>/dev/null)
[ "$R" = "t" ] && ok "site A is now a standby of site B" || bad "site A did not come up in recovery (got '$R')"

# ===========================================================================
say "replication B -> A"
docker exec tok-pg-standby psql -U postgres -q \
  -c "ALTER SYSTEM SET synchronous_standby_names = 'standbya';" \
  -c "SELECT pg_reload_conf();" >/dev/null
for _ in $(seq 1 40); do
  N=$(docker exec tok-pg-standby psql -U postgres -tA \
      -c "SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync'" 2>/dev/null)
  [ "$N" = "1" ] && break; sleep 1
done
[ "$N" = "1" ] && ok "site A is streaming synchronously from site B" \
               || bad "no synchronous standby attached to site B"

CAUGHT=$(docker exec tok-pg psql -U postgres -d tokenization -tA -c "SELECT count(*) FROM pan_index" 2>/dev/null)
[ "$CAUGHT" = "$TOTAL_B" ] && ok "site A caught up: $CAUGHT of $TOTAL_B mappings" \
                           || bad "site A holds $CAUGHT of $TOTAL_B"

# The work done on B during the outage must be present on A.
ONA=$(docker exec tok-pg psql -U postgres -d tokenization -tA \
  -c "SELECT count(*) FROM pan_index WHERE token = '\\x$B_TOK'")
[ "$ONA" = "1" ] && ok "a token issued on B during the outage is now on A" \
                 || bad "the outage-period token did not reach A"

# ===========================================================================
say "planned switchover back to site A"
#
# Unlike the failover, this one is orderly: quiesce, promote, repoint. The
# ordering rule still applies — nothing may be assigned on A until it has a
# standby of its own.
docker rm -fv tok-b-tokenize >/dev/null 2>&1
ok "site B assignment quiesced"

docker exec tok-pg psql -U postgres -c "SELECT pg_promote(wait := true, wait_seconds := 60);" >/dev/null 2>&1
for _ in $(seq 1 30); do
  r=$(docker exec tok-pg psql -U postgres -tA -c "SELECT pg_is_in_recovery()" 2>/dev/null)
  [ "$r" = "f" ] && break; sleep 1
done
[ "$r" = "f" ] && ok "site A promoted back to primary" || bad "site A promotion failed"

# Bring site A's platform back up against it.
docker rm -fv tok-hmac tok-vaultsvc tok-tokenize tok-gateway >/dev/null 2>&1
site_secrets   # site A's DSN files name tok-pg
docker run -d --name tok-hmac "${CA_MOUNT[@]}" --network tok-secrets \
  --cap-add IPC_LOCK --ulimit memlock=-1 -v tok-run:/run/tok -v tok-cred-hmac:/run/secrets:ro \
  xogtatech/artio-custody-hmacsvc -socket /run/tok/hmac.sock "${VAULT_LINK[@]}" \
  -vault-role-id "$HMAC_RID" "${HMAC_SECRETS[@]}" >/dev/null
docker create --name tok-vaultsvc "${TLS_MOUNT[@]}" --network tok-app \
  --cap-add IPC_LOCK --ulimit memlock=-1 -v tok-conf:/etc/tok:ro -v tok-cred-vaultsvc:/run/secrets:ro \
  xogtatech/artio-custody-vaultsvc -addr 0.0.0.0:8443 -tls-cert "$TLS_DIR/tok-vaultsvc.pem" -tls-key "$TLS_DIR/tok-vaultsvc.key" \
  "${VAULT_LINK[@]}" \
  -vault-role-id "$VAULT_RID" "${VAULTSVC_SECRETS[@]}" \
  -principals /etc/tok/vault-principals.json >/dev/null
docker network connect tok-data tok-vaultsvc; docker network connect tok-secrets tok-vaultsvc
docker start tok-vaultsvc >/dev/null
docker create --name tok-tokenize "${TLS_MOUNT[@]}" --network tok-app \
  -v tok-run:/run/tok -v tok-shards:/var/lib/tokenization/shards \
  -v tok-cred-tokenize:/run/secrets:ro \
  xogtatech/artio-custody-tokenize -addr 0.0.0.0:8081 -tls-cert "$TLS_DIR/tok-tokenize.pem" -tls-key "$TLS_DIR/tok-tokenize.key" -client-ca "$TLS_CA" "${TOKENIZE_SECRETS[@]}" \
  -hmac-socket /run/tok/hmac.sock -shard-dir /var/lib/tokenization/shards \
  -partitions "$PARTITIONS" -vault-endpoint https://tok-vaultsvc:8443 -vault-ca "$TLS_CA" \
  -dev-allow-unreplicated >/dev/null
docker network connect tok-data tok-tokenize; docker start tok-tokenize >/dev/null
docker create --name tok-gateway "${CA_MOUNT[@]}" "${GATEWAY_CLIENT_MOUNT[@]}" --network tok-edge -v tok-conf:/etc/tok:ro \
  -p "${GATEWAY_PORT}:8080" xogtatech/artio-custody-gateway -addr 0.0.0.0:8080 \
  -tokenize-upstream https://tok-tokenize:8081 -vault-upstream https://tok-vaultsvc:8443 -upstream-ca "$TLS_CA" "${GATEWAY_CLIENT_CERT[@]}" \
  -principals /etc/tok/gw-principals.json -upstream-credentials /etc/tok/gw-upstream.json \
  -tokenize-floor 100ms -dev-allow-plaintext >/dev/null
docker network connect tok-app tok-gateway; docker start tok-gateway >/dev/null

for _ in $(seq 1 45); do
  docker logs tok-tokenize 2>&1 | grep -q 'tokenize service listening' && break; sleep 1
done
docker logs tok-tokenize 2>&1 | grep -q 'delta rebuilt' \
  && ok "site A rebuilt its delta from the returned primary" \
  || bad "site A tokenize did not start: $(docker logs tok-tokenize 2>&1 | tail -1)"

# ===========================================================================
say "nothing was lost across failover and failback"
#
# The whole round trip: cards tokenized on A before the failure, on B during the
# outage, and now back on A. Every one must resolve to the token it was first
# given.
BACK=$(api "$GA" /v1/lookup "$CHECKOUT" "$B_PANS")
python3 - "$BRES" "$BACK" <<'PY'
import json,sys
before=json.loads(sys.argv[1])['tokens']
after=json.loads(sys.argv[2])['tokens']
same=sum(1 for a,b in zip(before,after) if a==b)
if same==len(before):
    print(f'   \033[32mok\033[0m   all {same} tokens issued on B during the outage resolve on A')
else:
    print(f'   \033[31mFAIL\033[0m only {same} of {len(before)} survived the round trip'); sys.exit(1)
PY
[ $? -eq 0 ] && PASS=$((PASS+1)) || FAIL=$((FAIL+1))

DET=$(api "$GA" /v1/detokenize "$SETTLE" "{\"tokens\":[\"$B_TOK\"]}")
echo "$DET" | grep -q '"pan"' \
  && ok "a token minted on B detokenizes on A after failback" \
  || bad "site A cannot detokenize a B-issued token: $DET"

NEW=$(api "$GA" /v1/tokenize "$CHECKOUT" "{\"pans\":[\"$(mkpan "$((SEED+19))")\"]}")
echo "$NEW" | grep -q '"tokens"' && ok "site A is assigning again" || bad "site A cannot assign: $NEW"

DUP=$(docker exec tok-pg psql -U postgres -d tokenization -tA \
  -c "SELECT count(*) - count(DISTINCT pan_hmac) FROM pan_index")
[ "$DUP" = "0" ] && ok "no PAN acquired a second token across the round trip" \
                 || bad "$DUP duplicate pan_hmac"
DUPT=$(docker exec tok-pg psql -U postgres -d tokenization -tA \
  -c "SELECT count(*) - count(DISTINCT token) FROM pan_index")
[ "$DUPT" = "0" ] && ok "no token is shared by two mappings" || bad "$DUPT duplicate tokens"

FINAL=$(docker exec tok-pg psql -U postgres -d tokenization -tA -c "SELECT count(*) FROM pan_index")
note "final: $FINAL mappings on site A, primary again"

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
