#!/usr/bin/env bash
# Dependency-failure permutations: take each dependency away and check that the
# platform does the safe thing rather than the convenient one.
#
# Section 9 is the reason this matters more here than in most systems: "If the
# standby falls behind or drops out, stop assigning new tokens... This is a hard
# gate in the assignment path, not a dashboard alert." A failure that degrades
# quietly is worse than one that stops, because a token released without a
# durable mapping cannot be recovered by any later backfill.
#
# Each cell restores what it broke before moving on.

set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
. .testenv/approle.env

G="http://127.0.0.1:${GATEWAY_PORT}"
CHECKOUT='checkout-app-credential-0000000001'
SETTLE='settlement-credential-00000000001'
PASS=0; FAIL=0
declare -a FAILURES=()

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
# recovers polls until the platform serves again. A fixed sleep would report a
# slow restart as a permanent failure, which is a different bug entirely.
recovers() { # recovers <label> <seconds>
  local deadline=$((SECONDS + $2)) code
  while [ $SECONDS -lt $deadline ]; do
    code=$(tokenize_new)
    [ "$code" = "200" ] && { PASS=$((PASS+1)); printf '   \033[32mok\033[0m   %-52s 200\n' "$1"; return; }
    sleep 2
  done
  FAIL=$((FAIL+1)); printf '   \033[31mFAIL\033[0m %-52s still %s after %ss\n' "$1" "$code" "$2"
  FAILURES+=("$1")
}
chk() {
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); printf '   \033[32mok\033[0m   %-52s %s\n' "$1" "$3"
  else FAIL=$((FAIL+1)); printf '   \033[31mFAIL\033[0m %-52s want %s, got %s\n' "$1" "$2" "$3"
       FAILURES+=("$1"); fi
}
# refused asserts that an assignment did NOT happen. Any non-200 qualifies:
# what matters is that no token reached the caller, not which way it failed.
refused() {
  if [ "$2" = "200" ]; then FAIL=$((FAIL+1)); printf '   \033[31mFAIL\033[0m %-52s ASSIGNED (200)\n' "$1"; FAILURES+=("$1")
  else PASS=$((PASS+1)); printf '   \033[32mok\033[0m   %-52s refused (%s)\n' "$1" "$2"; fi
}
_args() { ARGS=(-H 'Content-Type: application/json'); [ -n "$1" ] && ARGS+=(-H "Authorization: Bearer $1"); }
post() { _args "$2"; printf '%s' "$3" | curl -s -m 25 -o /dev/null -w '%{http_code}' -X POST "$G$1" "${ARGS[@]}" --data-binary @-; }

# A distinct new PAN per call, so every attempt is a genuine assignment rather
# than a lookup that would succeed from the delta regardless.
newpan() {
  python3 -c "
import random
body='4'+''.join(str(random.randint(0,9)) for _ in range(14))
s,d=0,True
for c in reversed(body):
    x=int(c)
    if d:
        x*=2
        if x>9: x-=9
    s+=x; d=not d
print(body+str((10-s%10)%10))"
}
tokenize_new() { post /v1/tokenize "$CHECKOUT" "{\"pans\":[\"$(newpan)\"]}"; }

wait_sync() {
  for _ in $(seq 1 40); do
    n=$(docker exec tok-pg psql -U postgres -tA \
        -c "SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync'" 2>/dev/null)
    [ "$n" = "1" ] && return 0; sleep 1
  done; return 1
}

BASE=$(tokenize_new); chk "baseline: everything up" 200 "$BASE"

# Seed a PAN this script can look up later. The environment starts empty, so
# assuming a well-known card is already tokenized gives a lookup that returns
# null and a downstream request that fails for reasons unrelated to the cell
# being tested.
KNOWN_PAN='4111111111111111'
post /v1/tokenize "$CHECKOUT" "{\"pans\":[\"$KNOWN_PAN\"]}" >/dev/null
KNOWN_TOK=$(_args "$CHECKOUT"; printf '%s' "{\"pans\":[\"$KNOWN_PAN\"]}" \
  | curl -s -X POST "$G/v1/lookup" "${ARGS[@]}" --data-binary @- \
  | sed 's/.*\["\([^"]*\)".*/\1/')
chk "seeded a known PAN for the lookup cells" 16 "${#KNOWN_TOK}"

# ---------------------------------------------------------------------------
say "standby down — section 9's hard gate"
docker stop -t 0 tok-pg-standby >/dev/null
sleep 3
# Assignment must stop. Postgres blocks the commit with no synchronous standby,
# so the request times out rather than returning a token — either way, nothing
# is released.
refused "new PAN is refused or blocked, never assigned" "$(tokenize_new)"
# Lookups of already-known PANs stay safe — they release nothing new. This is
# the "degrade to lookup-only" option the design offers.
chk "lookup of a known PAN still serves" 200 \
  "$(post /v1/lookup "$CHECKOUT" "{\"pans\":[\"$KNOWN_PAN\"]}")"
docker start tok-pg-standby >/dev/null; wait_sync && echo "   (standby restored)"
recovers "assignment resumes once the standby returns" 45

# ---------------------------------------------------------------------------
say "vault service down"
docker stop -t 0 tok-vaultsvc >/dev/null
sleep 2
# A new PAN cannot be stored, so it must not be assigned either — an index row
# without its vault counterpart is a token that can never be detokenized.
refused "new PAN is not assigned without the vault" "$(tokenize_new)"
chk "lookup of a known PAN still serves" 200 \
  "$(post /v1/lookup "$CHECKOUT" "{\"pans\":[\"$KNOWN_PAN\"]}")"
chk "detokenize fails cleanly" 502 "$(post /v1/detokenize "$SETTLE" '{"tokens":["deadbeefdeadbeef"]}')"
docker start tok-vaultsvc >/dev/null
recovers "recovers once the vault service returns" 45

# ---------------------------------------------------------------------------
say "HMAC service down — and the reconnect that was missing"
docker stop -t 0 tok-hmac >/dev/null
sleep 2
refused "nothing is hashed without k_index" "$(tokenize_new)"
docker start tok-hmac >/dev/null
# This is the bug the matrix found: before the client could redial, the tokenize
# service stayed broken forever once its connection died.
recovers "tokenize reconnects after hmacsvc restarts" 45

# ---------------------------------------------------------------------------
say "primary down"
docker stop -t 0 tok-pg >/dev/null
sleep 2
refused "no assignment without the system of record" "$(tokenize_new)"
docker start tok-pg >/dev/null
for _ in $(seq 1 40); do docker exec tok-pg pg_isready -U postgres -q 2>/dev/null && break; sleep 1; done
wait_sync
recovers "recovers once the primary returns" 60


# ---------------------------------------------------------------------------
# Deliberately last. Vault runs in dev mode, which keeps its storage in memory:
# restarting it discards every secret, policy and AppRole, so nothing that
# needs to re-authenticate can recover afterwards. That is a property of the
# test environment, not of the platform — but it means this cell destroys the
# environment and everything else must run first.
say "Vault down — section 14 open decision 2 (destructive: dev-mode Vault is in-memory)"
docker stop -t 0 tok-vault >/dev/null
sleep 2
# The keys were fetched at startup and are resident, so a Vault outage must not
# stop a running service. Section 11 frames this as a deliberate trade: holding
# key material for the process lifetime reduces the coupling at the cost of
# more exposure. This records which side of the trade the code is on, which is
# what section 14's second open decision is asking.
chk "tokenize keeps working without Vault" 200 "$(tokenize_new)"
chk "detokenize keeps working without Vault" 200 \
  "$(post /v1/detokenize "$SETTLE" "{\"tokens\":[\"$KNOWN_TOK\"]}")"
docker start tok-vault >/dev/null
printf '   note: dev-mode Vault came back empty; re-run up.sh before anything else\n'

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -gt 0 ] && printf 'failures:\n' && printf '  %s\n' "${FAILURES[@]}"
[ "$FAIL" -eq 0 ]
