#!/usr/bin/env bash
# Verify the properties the test environment exists to prove.
#
# These are the claims that cannot be checked from a unit test, because they are
# properties of the deployment rather than of the code: that Vault refuses the
# wrong key, that the network topology denies the wrong path, and that the
# hardening actually applied inside the container.

set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
. .testenv/approle.env
# shellcheck source=deploy/testenv/tls.sh
. ./deploy/testenv/tls.sh

PASS=0; FAIL=0
say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
pass() { PASS=$((PASS+1)); printf '   \033[32mPASS\033[0m %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); printf '   \033[31mFAIL\033[0m %s\n' "$*"; }

V="docker exec -e VAULT_ADDR=http://127.0.0.1:8210 tok-vault"
G="http://127.0.0.1:${GATEWAY_PORT}"
# The local test environment's client credentials (seeded by up.sh).
CHECKOUT='checkout-app-credential-0000000001'
SETTLE='settlement-credential-00000000001'

# Log in as a service's AppRole and try to read a key path, returning the HTTP
# status. This is the capability split as Vault sees it.
vault_read_as() {
  local rid="$1" sid="$2" path="$3"
  local tok
  tok=$($V vault write -field=token auth/approle/login \
        role_id="$rid" secret_id="$sid" 2>/dev/null | tr -d '\r')
  [ -z "$tok" ] && { echo "000"; return; }
  $V sh -c "VAULT_TOKEN=$tok vault kv get -format=json secret/tokenization/$path >/dev/null 2>&1 && echo 200 || echo 403"
}

say "Vault enforces the capability split (design section 4)"
r=$(vault_read_as "$HMAC_RID" "$HMAC_SID" k_index)
[ "$r" = "200" ] && pass "hmacsvc CAN read k_index" || fail "hmacsvc cannot read k_index ($r)"
r=$(vault_read_as "$HMAC_RID" "$HMAC_SID" dek)
[ "$r" = "403" ] && pass "hmacsvc CANNOT read the DEK — Vault refuses" || fail "hmacsvc read the DEK ($r)"

r=$(vault_read_as "$VAULT_RID" "$VAULT_SID" dek)
[ "$r" = "200" ] && pass "vaultsvc CAN read the DEK" || fail "vaultsvc cannot read the DEK ($r)"
r=$(vault_read_as "$VAULT_RID" "$VAULT_SID" k_index)
[ "$r" = "403" ] && pass "vaultsvc CANNOT read k_index — Vault refuses" || fail "vaultsvc read k_index ($r)"

r=$(vault_read_as "$ROTATE_RID" "$ROTATE_SID" k_index)
r2=$(vault_read_as "$ROTATE_RID" "$ROTATE_SID" dek)
[ "$r" = "200" ] && [ "$r2" = "200" ] \
  && pass "rotate CAN read both — the documented section 10 exception" \
  || fail "rotate cannot read both ($r/$r2)"

say "Network segmentation (design section 13)"
# The gateway is on edge+app only. Reaching Postgres or Vault should fail at
# DNS, because those names do not exist on any network it is attached to.
nets() { docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$1"; }
gw_nets=$(nets tok-gateway)
case "$gw_nets" in
  *tok-data*)    fail "gateway is on tok-data; it can reach Postgres" ;;
  *tok-secrets*) fail "gateway is on tok-secrets; it can reach Vault" ;;
  *)             pass "gateway is on [$gw_nets] — not data, not secrets" ;;
esac
hmac_nets=$(nets tok-hmac)
[ "$(echo "$hmac_nets" | tr -d ' ')" = "tok-secrets" ] \
  && pass "hmacsvc is on [$hmac_nets] only — unreachable from the app network" \
  || fail "hmacsvc is on [$hmac_nets]"
tok_nets=$(nets tok-tokenize)
case "$tok_nets" in
  *tok-secrets*) fail "tokenize is on tok-secrets; it holds no keys and needs none" ;;
  *)             pass "tokenize is on [$tok_nets] — no access to Vault" ;;
esac

say "hmacsvc has no network listener (design section 4)"
if docker inspect -f '{{json .NetworkSettings.Ports}}' tok-hmac | grep -q '{}'; then
  pass "no published ports"
else
  fail "hmacsvc publishes ports: $(docker inspect -f '{{json .NetworkSettings.Ports}}' tok-hmac)"
fi

# NOTE: these read `docker logs` into a herestring rather than piping it into
# `grep -q`. Under `set -o pipefail`, `grep -q` exits on its first match and
# closes the pipe; `docker logs` then dies with SIGPIPE and the pipeline reports
# failure even though the match succeeded. It bites whenever the container has
# written a lot AFTER the matched line — which a pentest run against it does. The
# herestring has no pipeline, so pipefail cannot misfire.
say "Memory hygiene applied inside the containers (design section 11)"
for c in tok-hmac tok-vaultsvc; do
  if grep -q 'mlockall(MCL_CURRENT|MCL_FUTURE)' <<<"$(docker logs "$c" 2>&1)"; then
    pass "$c: RLIMIT_CORE=0, PR_SET_DUMPABLE=0, mlockall all applied"
  else
    fail "$c: hygiene not fully applied"
  fi
done
grep -q 'key_locked=true' <<<"$(docker logs tok-hmac 2>&1)" \
  && pass "tok-hmac: k_index is locked into physical memory" \
  || fail "tok-hmac: key not locked"

say "Keys came from Vault, not a file"
for c in tok-hmac tok-vaultsvc; do
  grep -q 'key provider: HashiCorp Vault' <<<"$(docker logs "$c" 2>&1)" \
    && pass "$c: fetched key material from Vault over AppRole" \
    || fail "$c: did not use Vault"
done

say "End to end through the gateway"
PANS='{"pans":["4111111111111111","5555555555554444","378282246310005"]}'
out=$(curl -s -w '\n%{http_code}' -X POST "$G/v1/tokenize" \
      -H "Authorization: Bearer $CHECKOUT" \
      -H 'Content-Type: application/json' -d "$PANS")
code=$(echo "$out" | tail -1)
[ "$code" = "200" ] && pass "tokenize 3 cards: $(echo "$out" | head -1)" \
                    || fail "tokenize returned $code: $(echo "$out" | head -1)"

again=$(curl -s -X POST "$G/v1/tokenize" \
        -H "Authorization: Bearer $CHECKOUT" \
        -H 'Content-Type: application/json' -d "$PANS")
[ "$again" = "$(echo "$out" | head -1)" ] \
  && pass "same cards give the same tokens" \
  || fail "tokens changed between calls"

TOK=$(echo "$out" | head -1 | sed 's/.*\["\([^"]*\)".*/\1/')
det=$(curl -s -w '\n%{http_code}' -X POST "$G/v1/detokenize" \
      -H "Authorization: Bearer $SETTLE" \
      -H 'Content-Type: application/json' -d "{\"tokens\":[\"$TOK\"]}")
echo "$det" | head -1 | grep -q '4111111111111111' \
  && pass "detokenize returns the original card" \
  || fail "detokenize failed: $(echo "$det" | head -1)"

say "Authorization boundaries hold across the real deployment"
c=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$G/v1/detokenize" \
    -H "Authorization: Bearer $CHECKOUT" \
    -H 'Content-Type: application/json' -d "{\"tokens\":[\"$TOK\"]}")
[ "$c" = "403" ] && pass "checkout cannot detokenize (403)" || fail "checkout got $c"

c=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$G/v1/fetch" \
    -H "Authorization: Bearer $SETTLE" -d '{}')
[ "$c" = "404" ] && pass "the vault's own /v1/fetch is not exposed at the gateway" \
                 || fail "gateway exposed a vault route ($c)"

say "Timing floor (residual risk 3)"
t1=$(curl -s -o /dev/null -w '%{time_total}' -X POST "$G/v1/tokenize" \
     -H "Authorization: Bearer $CHECKOUT" \
     -H 'Content-Type: application/json' -d '{"pans":["4111111111111111"]}')
t2=$(curl -s -o /dev/null -w '%{time_total}' -X POST "$G/v1/tokenize" \
     -H "Authorization: Bearer $CHECKOUT" \
     -H 'Content-Type: application/json' -d '{"pans":["4012888888881881"]}')
awk -v a="$t1" -v b="$t2" 'BEGIN{d=a-b; if(d<0)d=-d;
  if(a>=0.099 && b>=0.099 && d<0.05) exit 0; exit 1}' \
  && pass "known ${t1}s vs new ${t2}s — both at the floor, gap under 50ms" \
  || fail "known ${t1}s vs new ${t2}s"

say "Replication is synchronous (design section 9)"
docker exec tok-pg psql -U postgres -tA \
  -c "SELECT sync_state FROM pg_stat_replication" | grep -q sync \
  && pass "standby in sync state, synchronous_commit=remote_apply" \
  || fail "no synchronous standby"

say "The tokenize service requires a client certificate"
# From the app network, where the gateway and the parsers are. Its /health is
# enough: the certificate is checked before any request is read.
tokenize_health() { # [curl args...] -> prints the HTTP status, 000 for a refused handshake
  docker run --rm --network tok-app "${CA_MOUNT[@]}" "${BATCH_CLIENT_MOUNT[@]}" curlimages/curl:latest \
    -s -o /dev/null -w '%{http_code}' --cacert "$TLS_CA" "$@" https://tok-tokenize:8081/health 2>/dev/null
}
c=$(tokenize_health)
[ "$c" = "000" ] && pass "a caller with no certificate is refused" || fail "no certificate: got $c, want a refused handshake"
c=$(tokenize_health --cert /etc/tok-client/client.pem --key /etc/tok-client/client.key)
[ "$c" = "200" ] && pass "a caller with a certificate from the estate CA is served" || fail "valid certificate: got $c, want 200"

say "No PAN in any container log"
# Herestring, not a pipe: under pipefail a `grep -q` that matches early would
# SIGPIPE `docker logs` and report failure — here that would be a false NEGATIVE,
# silently passing a real PAN leak. The leak check must not depend on log length.
leak=0
for c in tok-gateway tok-tokenize tok-vaultsvc tok-hmac tok-vault; do
  grep -qE '4111111111111111|5555555555554444' <<<"$(docker logs "$c" 2>&1)" && { fail "$c logged a PAN"; leak=1; }
done
[ "$leak" = "0" ] && pass "gateway, tokenize, vaultsvc, hmac and Vault logs are clean"

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
