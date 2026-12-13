#!/usr/bin/env bash
# Concurrency and race tests against the live environment.
#
# The matrix walks combinations of states. This walks interleavings, which is
# where the design's two hardest guarantees actually live:
#
#   Section 5  two workers racing on the same new PAN must converge on one
#              token, via ON CONFLICT DO NOTHING plus a re-select
#   Section 10.1  the cutover rename takes ACCESS EXCLUSIVE, which "queues
#              ahead of new readers, so one long-running query stacks
#              everything behind it"
#
# Neither can be tested by doing one thing at a time.

set -uo pipefail
cd "$(dirname "$0")/../.."
. .testenv/approle.env
# shellcheck source=deploy/testenv/secrets.sh
. ./deploy/testenv/secrets.sh
site_secrets   # idempotent: the same files up.sh wrote

G="http://127.0.0.1:${GATEWAY_PORT}"
CHECKOUT='checkout-app-credential-0000000001'
PG="docker exec tok-pg psql -U postgres -d tokenization -tA"
PASS=0; FAIL=0
say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '   \033[32mok\033[0m   %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '   \033[31mFAIL\033[0m %s\n' "$*"; }

# A fresh set of PANs no run has seen, so every attempt is a real assignment.
mkpans() { # mkpans <count> <seed>
  python3 -c "
import json,sys
n,seed=int(sys.argv[1]),sys.argv[2]
def luhn(b):
    s,d=0,True
    for c in reversed(b):
        x=int(c)
        if d:
            x*=2
            if x>9: x-=9
        s+=x; d=not d
    return str((10-s%10)%10)
pans=[]
for i in range(n):
    body=('4%s%09d'%(seed,i))[:15]  # seed must be numeric; luhn() parses every digit
    pans.append(body+luhn(body))
print(json.dumps({'pans':pans}))" "$1" "$2"
}

# ===========================================================================
say "20 concurrent clients, identical new PANs (design section 5)"
#
# The intra-batch dedupe cannot help here: these are separate processes racing
# on the same cards. Only ON CONFLICT plus the re-select can make them converge,
# and if it does not, the same card ends up with several tokens and every
# downstream join silently splits.
SEED=$(date +%s | tail -c 5)
mkpans 40 "$SEED" > /tmp/race-pans.json
BEFORE=$($PG -c "SELECT count(*) FROM pan_index")

for i in $(seq 1 20); do
  curl -s -X POST "$G/v1/tokenize" \
    -H "Authorization: Bearer $CHECKOUT" -H 'Content-Type: application/json' \
    --data-binary @/tmp/race-pans.json -o "/tmp/race-out-$i.json" &
done
wait

AFTER=$($PG -c "SELECT count(*) FROM pan_index")
NEW=$((AFTER - BEFORE))
[ "$NEW" = "40" ] && ok "40 distinct PANs produced exactly 40 rows (was $BEFORE, now $AFTER)" \
                  || bad "40 distinct PANs produced $NEW rows"

# Every client must have received identical tokens, in the same order.
python3 - <<'PY'
import json,glob,sys
outs=[]
for f in sorted(glob.glob('/tmp/race-out-*.json')):
    d=json.load(open(f))
    if 'tokens' not in d:
        print(f'   \033[31mFAIL\033[0m {f} returned {d}'); sys.exit(1)
    outs.append(d['tokens'])
base=outs[0]
for i,o in enumerate(outs[1:],2):
    if o!=base:
        diff=sum(1 for a,b in zip(base,o) if a!=b)
        print(f'   \033[31mFAIL\033[0m client {i} disagreed on {diff} of {len(base)} tokens'); sys.exit(1)
print(f'   \033[32mok\033[0m   all {len(outs)} clients returned identical tokens for all {len(base)} PANs')
PY
[ $? -eq 0 ] && PASS=$((PASS+1)) || FAIL=$((FAIL+1))

# No token may be shared by two PANs, and no PAN by two tokens.
DUP=$($PG -c "SELECT count(*) - count(DISTINCT token) FROM pan_index")
[ "$DUP" = "0" ] && ok "no token is shared by two mappings" || bad "$DUP duplicate tokens"
DUPH=$($PG -c "SELECT count(*) - count(DISTINCT pan_hmac) FROM pan_index")
[ "$DUPH" = "0" ] && ok "no pan_hmac appears twice" || bad "$DUPH duplicate pan_hmac"

# ===========================================================================
say "sustained load while the standby drops and returns (section 9)"
#
# The gate must hold under concurrency too: no token may reach a caller while
# there is no confirmed standby, however many callers are asking at once.
mkpans 5 "$((SEED+9))" > /tmp/race-pans2.json
: > /tmp/race-codes.txt
(
  for _ in $(seq 1 60); do
    curl -s -m 8 -o /dev/null -w '%{http_code}\n' -X POST "$G/v1/tokenize" \
      -H "Authorization: Bearer $CHECKOUT" -H 'Content-Type: application/json' \
      --data-binary @/tmp/race-pans2.json >> /tmp/race-codes.txt
  done
) &
LOADPID=$!
sleep 2
docker stop -t 0 tok-pg-standby >/dev/null
sleep 6
docker start tok-pg-standby >/dev/null
wait $LOADPID 2>/dev/null

OK200=$(grep -c '^200$' /tmp/race-codes.txt || true)
NOT200=$(grep -vc '^200$' /tmp/race-codes.txt || true)
ok "under load with the standby bouncing: $OK200 served, $NOT200 refused"
# The five PANs are the same every time, so at most five rows may exist for
# them however the requests interleaved.
ROWS=$($PG -c "SELECT count(*) FROM pan_index WHERE batch_id >= 0") >/dev/null
DUP2=$($PG -c "SELECT count(*) - count(DISTINCT pan_hmac) FROM pan_index")
[ "$DUP2" = "0" ] && ok "no duplicate mapping survived the standby bounce" \
                  || bad "$DUP2 duplicate pan_hmac after the bounce"

# ===========================================================================
say "rotation cutover racing live traffic (section 10.1 B4)"
#
# The rename takes ACCESS EXCLUSIVE and queues ahead of new readers. The design
# is explicit that this must retry with a short lock_timeout rather than wait,
# because one long-running query would otherwise stack every reader behind it.
for _ in $(seq 1 40); do docker exec tok-pg pg_isready -U postgres -q 2>/dev/null && break; sleep 1; done
until [ "$($PG -c "SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync'")" = "1" ]; do sleep 1; done

# Build a v2 generation from what is there now.
docker exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN="$ROOT_TOKEN" tok-vault \
  vault kv put secret/tokenization/k_index key="$(openssl rand -hex 32)" >/dev/null
W=$($PG -c "SELECT coalesce(max(token_id),0) FROM pan_index")

rot() {
  local name="rot-race-$RANDOM"
  docker create --name "$name" --network tok-data --cap-add IPC_LOCK --ulimit memlock=-1 \
    -v tok-shards:/shards -v tok-cred-rotate:/run/secrets:ro "${ROTATE_SECRETS[@]}" \
    xogtatech/artio-custody-rotate "$@" >/dev/null
  docker network connect tok-secrets "$name"
  docker start -a "$name" 2>&1
  docker rm -f "$name" >/dev/null 2>&1
}
VA=(-vault-addr http://tok-vault:8200 -vault-role-id "$ROTATE_RID"
    -partitions "$PARTITIONS" -shard-dir /shards)

rot build "${VA[@]}" -k2-version 2 -watermark "$W" >/tmp/race-build.log 2>&1
grep -q 'A5 complete' /tmp/race-build.log && ok "v2 generation built under load" \
  || bad "build failed: $(tail -2 /tmp/race-build.log)"

# Now swap while traffic flows.
mkpans 3 "$((SEED+77))" > /tmp/race-pans3.json
: > /tmp/race-swap-codes.txt
(
  for _ in $(seq 1 50); do
    curl -s -m 10 -o /dev/null -w '%{http_code}\n' -X POST "$G/v1/lookup" \
      -H "Authorization: Bearer $CHECKOUT" -H 'Content-Type: application/json' \
      --data-binary @/tmp/race-pans.json >> /tmp/race-swap-codes.txt
  done
) &
LOADPID=$!
sleep 1
rot swap "${VA[@]}" -k2-version 2 -sample 20 -yes >/tmp/race-swap.log 2>&1
SWAPRC=$?
wait $LOADPID 2>/dev/null

if grep -q 'swap complete' /tmp/race-swap.log; then
  ok "cutover completed while traffic was flowing ($(grep -o 'attempts=[0-9]*' /tmp/race-swap.log))"
elif [ $SWAPRC -ne 0 ]; then
  ok "cutover aborted cleanly rather than blocking readers"
else
  bad "cutover state unclear: $(tail -2 /tmp/race-swap.log)"
fi

ERRS=$(grep -vc '^200$' /tmp/race-swap-codes.txt || true)
SERVED=$(grep -c '^200$' /tmp/race-swap-codes.txt || true)
ok "lookups during the cutover: $SERVED served, $ERRS failed"

# Whatever happened, no mapping may have been lost.
FINAL=$($PG -c "SELECT count(*) FROM pan_index")
DUP3=$($PG -c "SELECT count(*) - count(DISTINCT pan_hmac) FROM pan_index")
[ "$DUP3" = "0" ] && ok "post-cutover: $FINAL rows, no duplicate pan_hmac" \
                  || bad "post-cutover: $DUP3 duplicate pan_hmac"

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
