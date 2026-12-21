#!/usr/bin/env bash
# Systematic permutation matrix against the running test environment.
#
# verify.sh checks that each property holds once. This walks the combinations,
# because the interesting failures are in the cells nobody thought about: the
# principal that was never meant to reach an endpoint, the PAN length nobody
# tested, the dependency that went away at the wrong moment.
#
# Every cell states its expected outcome, so an unexpected PASS is as visible as
# a failure.

set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
. .testenv/approle.env
# shellcheck source=deploy/testenv/tls.sh
. ./deploy/testenv/tls.sh

G="http://127.0.0.1:${GATEWAY_PORT}"
PASS=0; FAIL=0; ROWS=0
declare -a FAILURES=()

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
row()  { printf '   %-46s %-9s %s\n' "$1" "$2" "$3"; }
chk() { # chk <label> <expected> <actual>
  ROWS=$((ROWS+1))
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); row "$1" "want $2" $'\033[32mok\033[0m'
  else FAIL=$((FAIL+1)); row "$1" "want $2" $'\033[31mgot '"$3"$'\033[0m'; FAILURES+=("$1: want $2, got $3"); fi
}

CHECKOUT='checkout-app-credential-0000000001'
SETTLE='settlement-credential-00000000001'
DISPLAY='display-app-credential-000000001'

# Build curl arguments as an array. `${2:+-H "..."}` is unreliable: whether it
# splits into separate arguments depends on the shell, and a header that does
# not split correctly silently becomes no header at all — which reads as a
# genuine 401 and sent me looking for an authorization bug that was not there.
_args() { # _args <cred> -> sets ARGS
  ARGS=(-H 'Content-Type: application/json')
  [ -n "$1" ] && ARGS+=(-H "Authorization: Bearer $1")
}
# Bodies go in on stdin rather than as an argument. Passing JSON through
# several layers of shell quoting into `docker run curl -d ...` is a reliable
# way to lose a character and then spend an hour blaming the service; @- takes
# it verbatim.
post() { # post <endpoint> <cred> <body> -> status
  _args "$2"
  printf '%s' "$3" | curl -s -o /dev/null -w '%{http_code}' -X POST "$G$1" "${ARGS[@]}" --data-binary @-
}
postbody() {
  _args "$2"
  printf '%s' "$3" | curl -s -X POST "$G$1" "${ARGS[@]}" --data-binary @-
}

# A token to exercise the read paths with.
SEED=$(postbody /v1/tokenize "$CHECKOUT" '{"pans":["4111111111111111"]}')
TOK=$(echo "$SEED" | sed 's/.*\["\([^"]*\)".*/\1/')
PANBODY='{"pans":["4111111111111111"]}'
TOKBODY="{\"tokens\":[\"$TOK\"]}"

# =============================================================== authz matrix =
# Every identity against every endpoint. The design's whole scope-reduction
# argument rests on these cells being right: section 13 says an application
# receiving detokenized data is CDE by definition, so a caller reaching
# /v1/detokenize that should not is a scope leak.
say "gateway: identity × endpoint (20 cells)"
printf '   %-46s %-9s %s\n' "CELL" "EXPECT" "RESULT"
for id in "checkout:$CHECKOUT" "settlement:$SETTLE" "display:$DISPLAY" "none:" "bogus:not-a-real-credential-xxxxx"; do
  name="${id%%:*}"; cred="${id#*:}"
  for ep in lookup tokenize detokenize attributes; do
    case "$ep" in
      lookup|tokenize) body="$PANBODY" ;;
      *)               body="$TOKBODY" ;;
    esac
    # Expected: unauthenticated identities always 401; otherwise 200 only where
    # the capability was granted.
    case "$name:$ep" in
      none:*|bogus:*)        want=401 ;;
      checkout:lookup)       want=200 ;;
      checkout:tokenize)     want=200 ;;
      settlement:detokenize) want=200 ;;
      display:attributes)    want=200 ;;
      *)                     want=403 ;;
    esac
    chk "$name -> /v1/$ep" "$want" "$(post "/v1/$ep" "$cred" "$body")"
  done
done

# ========================================================== vault authz matrix =
# The same exercise one hop in, where store and fetch must be separately
# authorized (section 4).
say "vault service: identity × endpoint (8 cells)"
vpost() {
  _args "$2"
  printf '%s' "$3" | docker run --rm -i --network tok-app "${CA_MOUNT[@]}" curlimages/curl:latest \
    -s -o /dev/null -w '%{http_code}' --cacert "$TLS_CA" \
    -X POST "https://tok-vaultsvc:8443$1" "${ARGS[@]}" --data-binary @- 2>/dev/null
}
TOKENIZE_CRED='tokenize-service-store-credential-01'
GW_CRED='gateway-to-vault-credential-000001'
STORE_BODY='{"entries":[]}'
for id in "tokenize-svc:$TOKENIZE_CRED" "gateway:$GW_CRED"; do
  name="${id%%:*}"; cred="${id#*:}"
  for ep in store fetch attributes; do
    case "$ep" in store) body="$STORE_BODY" ;; *) body="$TOKBODY" ;; esac
    case "$name:$ep" in
      tokenize-svc:store) want=200 ;;
      tokenize-svc:*)     want=403 ;;
      gateway:store)      want=403 ;;
      gateway:*)          want=200 ;;
    esac
    chk "$name -> vault /v1/$ep" "$want" "$(vpost "/v1/$ep" "$cred" "$body")"
  done
done
# BIN is a separate grant from last four.
#
# Build the body into a variable first. Inlining escaped JSON inside a command
# substitution that is itself inside a quoted argument loses the body silently,
# and an empty body reads as "malformed request body" — which looks exactly
# like a service bug and is not one.
BINBODY="{\"tokens\":[\"$TOK\"],\"include_bin\":true}"
chk "gateway -> attributes with BIN" 200 "$(vpost /v1/attributes "$GW_CRED" "$BINBODY")"

# ======================================================= Vault approle × path =
say "Vault: AppRole × key path (6 cells)"
V="docker exec -e VAULT_ADDR=http://127.0.0.1:8210 tok-vault"
vread() {
  local tok; tok=$($V vault write -field=token auth/approle/login \
    role_id="$1" secret_id="$2" 2>/dev/null | tr -d '\r')
  [ -z "$tok" ] && { echo 000; return; }
  $V sh -c "VAULT_TOKEN=$tok vault kv get secret/tokenization/$3 >/dev/null 2>&1 && echo 200 || echo 403"
}
for role in "hmac:$HMAC_RID:$HMAC_SID" "vault:$VAULT_RID:$VAULT_SID" "rotate:$ROTATE_RID:$ROTATE_SID"; do
  IFS=: read -r rn rid sid <<<"$role"
  for path in k_index dek; do
    case "$rn:$path" in
      hmac:k_index|vault:dek|rotate:*) want=200 ;;
      *)                               want=403 ;;
    esac
    chk "approle $rn -> $path" "$want" "$(vread "$rid" "$sid" "$path")"
  done
done

# ============================================================= PAN length × op =
# ISO/IEC 7812 permits 12 to 19 digits. Every one must survive the whole
# pipeline: HMAC, constant-width packing, AEAD, and back.
say "PAN length 12..19 × round trip (8 cells)"
for n in 12 13 14 15 16 17 18 19; do
  pan=$(python3 -c "
n=$n
body='4'+'0'*(n-2)
s,d=0,True
for c in reversed(body):
    x=int(c)
    if d:
        x*=2
        if x>9: x-=9
    s+=x; d=not d
print(body+str((10-s%10)%10))")
  t=$(postbody /v1/tokenize "$CHECKOUT" "{\"pans\":[\"$pan\"]}" | sed 's/.*\["\([^"]*\)".*/\1/')
  back=$(docker run --rm --network tok-app "${CA_MOUNT[@]}" curlimages/curl:latest -s --cacert "$TLS_CA" \
    -X POST "https://tok-vaultsvc:8443/v1/fetch" -H "Authorization: Bearer $GW_CRED" \
    -H 'Content-Type: application/json' -d "{\"tokens\":[\"$t\"]}" 2>/dev/null \
    | sed 's/.*"pan":"\([0-9]*\)".*/\1/')
  chk "$n-digit PAN round trip" "$pan" "$back"
done

# ============================================================== batch shapes =
say "batch shape × tokenize (6 cells)"
chk "empty batch"            400 "$(post /v1/tokenize "$CHECKOUT" '{"pans":[]}')"
chk "single PAN"             200 "$(post /v1/tokenize "$CHECKOUT" "$PANBODY")"
chk "100 PANs (at ceiling)"  200 "$(post /v1/tokenize "$CHECKOUT" "$(python3 -c '
import json;print(json.dumps({"pans":["4111111111111111"]*100}))')")"
chk "101 PANs (over ceiling)" 403 "$(post /v1/tokenize "$CHECKOUT" "$(python3 -c '
import json;print(json.dumps({"pans":["4111111111111111"]*101}))')")"
chk "all duplicates"         200 "$(post /v1/tokenize "$CHECKOUT" "$(python3 -c '
import json;print(json.dumps({"pans":["4012888888881881"]*50}))')")"
chk "malformed PAN"          400 "$(post /v1/tokenize "$CHECKOUT" '{"pans":["4111x11111111111"]}')"

# Duplicates in one batch must collapse to one token.
uniq=$(postbody /v1/tokenize "$CHECKOUT" "$(python3 -c '
import json;print(json.dumps({"pans":["4012888888881881"]*50}))')" \
  | python3 -c 'import json,sys;print(len(set(json.load(sys.stdin)["tokens"])))')
chk "50 duplicates -> 1 distinct token" 1 "$uniq"

# ============================================================ malformed input =
say "malformed input × endpoint (6 cells)"
chk "truncated JSON to /tokenize"  400 "$(post /v1/tokenize "$CHECKOUT" '{"pans":["411')"
chk "wrong field name"             400 "$(post /v1/tokenize "$CHECKOUT" '{"cards":["4111111111111111"]}')"
chk "non-hex token to /detokenize" 500 "$(post /v1/detokenize "$SETTLE" '{"tokens":["zzzz"]}')"
chk "zero token to /detokenize"    500 "$(post /v1/detokenize "$SETTLE" '{"tokens":["0000000000000000"]}')"
chk "forged token to /detokenize"  422 "$(post /v1/detokenize "$SETTLE" '{"tokens":["deadbeefdeadbeef"]}')"
chk "empty token list"             200 "$(post /v1/detokenize "$SETTLE" '{"tokens":[]}')"

printf '\n\033[1m%d cells: %d passed, %d failed\033[0m\n' "$ROWS" "$PASS" "$FAIL"
if [ "$FAIL" -gt 0 ]; then
  printf '\nfailures:\n'; printf '  %s\n' "${FAILURES[@]}"
fi
[ "$FAIL" -eq 0 ]
