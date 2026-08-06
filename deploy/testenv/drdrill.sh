#!/usr/bin/env bash
# The DR drill from section 9, which is explicit about what makes it a drill:
#
#	DR drills must exercise the key path. Vault auth binds to service identity
#	— AppRole, Kubernetes service account, TLS cert — so policies that work
#	from the primary can silently fail from DR if nobody tries. A drill that
#	only fails over the database proves nothing here. It must include: DR
#	fetches both keys, tokenizes a new PAN, and detokenizes an existing token.
#
# So the two assertions that matter are at the end, and neither is about
# Postgres: a NEW PAN must be assignable and an EXISTING token detokenizable,
# from a platform that fetched its keys after the failover.
#
#   ./deploy/testenv/up.sh && ./deploy/testenv/drdrill.sh
#
# WHAT THIS DOES NOT MODEL
#
# Vault DR replication and the promotion of a DR secondary. That is a Vault
# Enterprise feature and this environment runs one dev-mode Vault, so the
# "promote Vault, then Postgres, then the platform" ordering in section 9 is
# only partly exercised: the platform does re-authenticate and re-fetch both
# keys after the failover, which is the half that catches a policy bound to the
# wrong identity. The DR operation token and the unseal ceremony ahead of it are
# human steps this cannot rehearse — and section 9 warns those are the ones on
# the RTO critical path.

set -uo pipefail
cd "$(dirname "$0")/../.."
. .testenv/approle.env

G="http://127.0.0.1:${GATEWAY_PORT}"
CHECKOUT='checkout-app-credential-0000000001'
SETTLE='settlement-credential-00000000001'
PASS=0; FAIL=0
say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '   \033[32mok\033[0m   %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '   \033[31mFAIL\033[0m %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }

_args() { ARGS=(-H 'Content-Type: application/json'); [ -n "$1" ] && ARGS+=(-H "Authorization: Bearer $1"); }
api() { _args "$2"; printf '%s' "$3" | curl -s -m 20 -X POST "$G$1" "${ARGS[@]}" --data-binary @-; }
code() { _args "$2"; printf '%s' "$3" | curl -s -m 20 -o /dev/null -w '%{http_code}' -X POST "$G$1" "${ARGS[@]}" --data-binary @-; }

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
say "before the failure: establish something to lose"
PRE_PANS="{\"pans\":[\"$(mkpan "${SEED}1")\",\"$(mkpan "${SEED}2")\",\"$(mkpan "${SEED}3")\"]}"
PRE=$(api /v1/tokenize "$CHECKOUT" "$PRE_PANS")
echo "$PRE" | grep -q '"tokens"' && ok "3 cards tokenized on the primary" \
                                 || { bad "baseline tokenize failed: $PRE"; exit 1; }
PRE_TOK=$(echo "$PRE" | sed 's/.*\["\([^"]*\)".*/\1/')
note "sample token: $PRE_TOK"

# Under remote_apply these are already on the standby — that is the ordering
# rule. Confirm it before pulling the primary, so a later miss cannot be blamed
# on replication lag.
ONDR=$(docker exec tok-pg-standby psql -U postgres -d tokenization -tA \
  -c "SELECT count(*) FROM pan_index WHERE token = '\\x$PRE_TOK'")
[ "$ONDR" = "1" ] && ok "the mapping is already on the standby" \
                  || bad "the standby does not have it (count=$ONDR)"

TOTAL_BEFORE=$(docker exec tok-pg psql -U postgres -d tokenization -tA -c "SELECT count(*) FROM pan_index")
note "primary holds $TOTAL_BEFORE mappings"

# ===========================================================================
say "the failure: primary site is lost"
docker stop -t 0 tok-pg >/dev/null
ok "primary stopped"
c=$(code /v1/tokenize "$CHECKOUT" "{\"pans\":[\"$(mkpan "${SEED}9")\"]}")
[ "$c" != "200" ] && ok "assignment fails while there is no primary ($c)" \
                  || bad "a token was assigned with no primary"

# ===========================================================================
say "promote the standby (section 9 step 2)"
docker exec tok-pg-standby psql -U postgres -c "SELECT pg_promote(wait := true, wait_seconds := 60);" >/dev/null 2>&1
for _ in $(seq 1 30); do
  r=$(docker exec tok-pg-standby psql -U postgres -tA -c "SELECT pg_is_in_recovery()" 2>/dev/null)
  [ "$r" = "f" ] && break; sleep 1
done
[ "$r" = "f" ] && ok "standby promoted; pg_is_in_recovery() is false" \
               || { bad "promotion did not complete"; exit 1; }

SURVIVED=$(docker exec tok-pg-standby psql -U postgres -d tokenization -tA -c "SELECT count(*) FROM pan_index")
[ "$SURVIVED" = "$TOTAL_BEFORE" ] && ok "all $SURVIVED mappings survived the failover" \
                                  || bad "promoted node holds $SURVIVED of $TOTAL_BEFORE"

# The promoted node has no standby of its own, so section 9's gate must now
# refuse assignment. This is the part of a real failover that surprises people:
# the platform comes up, reads are fine, and writes are still blocked until a
# new standby exists or someone accepts the risk explicitly.
say "the gate after promotion — no standby exists yet"
GATE=$(docker exec tok-pg-standby psql -U postgres -tA \
  -c "SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync'")
note "synchronous standbys attached to the promoted node: $GATE"

# ===========================================================================
say "restart the platform against DR, re-fetching both keys (section 9 step 3)"
#
# This is the half of the drill that a database-only failover skips. Every
# service re-authenticates to Vault with its own AppRole and fetches its key
# again. A policy bound to an identity that only works from the primary site
# fails here, loudly, rather than at 3am.
DR_DSN="postgres://postgres:${PG_PASS}@tok-pg-standby:5432/tokenization"
docker rm -f tok-hmac tok-vaultsvc tok-tokenize >/dev/null 2>&1

docker run -d --name tok-hmac --network tok-secrets \
  --cap-add IPC_LOCK --ulimit memlock=-1 -v tok-run:/run/tok \
  tok/hmacsvc -socket /run/tok/hmac.sock \
  -vault-addr http://tok-vault:8200 \
  -vault-role-id "$HMAC_RID" -vault-secret-id "$HMAC_SID" >/dev/null

docker create --name tok-vaultsvc --network tok-app \
  --cap-add IPC_LOCK --ulimit memlock=-1 -v tok-conf:/etc/tok:ro \
  tok/vaultsvc -addr 0.0.0.0:8443 -dsn "$DR_DSN" \
  -vault-addr http://tok-vault:8200 \
  -vault-role-id "$VAULT_RID" -vault-secret-id "$VAULT_SID" \
  -principals /etc/tok/vault-principals.json >/dev/null
docker network connect tok-data tok-vaultsvc
docker network connect tok-secrets tok-vaultsvc
docker start tok-vaultsvc >/dev/null

# The promoted node has no standby, so the gate would refuse to start. A real
# failover faces exactly this choice, and section 9 offers both answers: stop
# assigning, or degrade. Taking the explicit opt-out here is the documented
# second option, and it is deliberately noisy in the log.
docker create --name tok-tokenize --network tok-app \
  -v tok-run:/run/tok -v tok-shards:/var/lib/tokenization/shards \
  -e VAULT_CREDENTIAL=tokenize-service-store-credential-01 \
  tok/tokenize -addr 0.0.0.0:8081 -dsn "$DR_DSN" \
  -hmac-socket /run/tok/hmac.sock -shard-dir /var/lib/tokenization/shards \
  -partitions "$PARTITIONS" -vault-endpoint http://tok-vaultsvc:8443 \
  -dev-allow-unreplicated >/dev/null
docker network connect tok-data tok-tokenize
docker start tok-tokenize >/dev/null

for _ in $(seq 1 45); do
  docker logs tok-tokenize 2>&1 | grep -q 'tokenize service listening' && break; sleep 1
done

docker logs tok-hmac 2>&1 | grep -q 'key provider: HashiCorp Vault' \
  && ok "hmacsvc re-authenticated to Vault and fetched k_index from DR" \
  || bad "hmacsvc did not fetch its key after failover: $(docker logs tok-hmac 2>&1 | tail -1)"
docker logs tok-vaultsvc 2>&1 | grep -q 'DEKs loaded' \
  && ok "vaultsvc re-authenticated to Vault and fetched the DEK from DR" \
  || bad "vaultsvc did not fetch its key after failover: $(docker logs tok-vaultsvc 2>&1 | tail -1)"
docker logs tok-tokenize 2>&1 | grep -q 'delta rebuilt' \
  && ok "tokenize rebuilt its delta from the promoted node" \
  || bad "tokenize did not come up: $(docker logs tok-tokenize 2>&1 | tail -1)"

# ===========================================================================
say "the two assertions section 9 actually requires"
#
#   "It must include: DR fetches both keys, tokenizes a new PAN, and
#    detokenizes an existing token."

NEWPAN=$(mkpan "${SEED}7")
NEW=$(api /v1/tokenize "$CHECKOUT" "{\"pans\":[\"$NEWPAN\"]}")
if echo "$NEW" | grep -q '"tokens"'; then
  NEWTOK=$(echo "$NEW" | sed 's/.*\["\([^"]*\)".*/\1/')
  ok "DR tokenized a NEW PAN -> $NEWTOK"
else
  bad "DR could not tokenize a new PAN: $NEW"
fi

DET=$(api /v1/detokenize "$SETTLE" "{\"tokens\":[\"$PRE_TOK\"]}")
if echo "$DET" | grep -q '"pan"'; then
  ok "DR detokenized a token issued BEFORE the failover"
else
  bad "DR could not detokenize a pre-failover token: $DET"
fi

# And the mappings are unchanged — a failover that silently re-tokenized would
# be worse than one that failed.
POST=$(api /v1/lookup "$CHECKOUT" "$PRE_PANS")
python3 - "$PRE" "$POST" <<'PY'
import json,sys
before=json.loads(sys.argv[1])['tokens']
after=json.loads(sys.argv[2])['tokens']
same=sum(1 for a,b in zip(before,after) if a==b)
if same==len(before):
    print(f'   \033[32mok\033[0m   all {same} pre-failover tokens are unchanged on DR')
else:
    print(f'   \033[31mFAIL\033[0m only {same} of {len(before)} tokens survived unchanged')
    sys.exit(1)
PY
[ $? -eq 0 ] && PASS=$((PASS+1)) || FAIL=$((FAIL+1))

say "summary"
note "This drill exercised the key path, which section 9 says a database-only"
note "failover does not. It did NOT exercise Vault DR promotion or the unseal"
note "ceremony ahead of it — see the header, and section 14's open decision."
printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
printf 'The environment is now failed over. Run up.sh to rebuild it.\n'
[ "$FAIL" -eq 0 ]
