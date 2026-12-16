#!/usr/bin/env bash
# Rehearse a DEK rotation against the running test environment: the key that
# seals card numbers in the vault, section 10's online re-encrypt.
#
#   1. cards tokenised under DEK v1
#   2. DEK v2 written to Vault (a new KV version is the new key)
#   3. the vault service restarted with v1 and v2 loaded: new cards are sealed
#      under v2, old ones still open under v1
#   4. `vaultsvc -rotate-dek` re-encrypts the v1 rows under v2, online, and
#      opens a sample under v2
#   5. every card detokenises to the same number, tokens unchanged
#   6. the vault service restarted with v2 alone: v1 is retired
#
# Real Vault, real Postgres with its standby, every service in its own
# container throughout; the stack serves while step 4 runs.

set -euo pipefail
cd "$(dirname "$0")/../.."
. .testenv/approle.env
# shellcheck source=deploy/testenv/secrets.sh
. ./deploy/testenv/secrets.sh
site_secrets   # idempotent: the same files up.sh wrote

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '   %s\n' "$*"; }
G="http://127.0.0.1:${GATEWAY_PORT}"
CHECKOUT='Authorization: Bearer checkout-app-credential-0000000001'
SETTLEMENT='Authorization: Bearer settlement-credential-00000000001'

cards() { # cards <first> <count>: Luhn-valid test card numbers as {"pans":[...]}
  python3 - "$1" "$2" <<'PY'
import json, sys
def luhn(b):
    s, d = 0, True
    for c in reversed(b):
        x = int(c)
        if d:
            x *= 2
            if x > 9: x -= 9
        s += x; d = not d
    return str((10 - s % 10) % 10)
first, n = int(sys.argv[1]), int(sys.argv[2])
print(json.dumps({'pans': [('4%014d' % i) + luhn('4%014d' % i) for i in range(first, first + n)]}))
PY
}
by_version() {
  docker exec tok-pg psql -U postgres -d tokenization -tA \
    -c "SELECT 'v' || dek_version || '=' || count(*) FROM vault GROUP BY dek_version ORDER BY dek_version" | tr '\n' ' '
}
# The vault service, as up.sh starts it, with the DEK versions given.
vaultsvc_with() {
  docker rm -f tok-vaultsvc >/dev/null
  docker create --name tok-vaultsvc --network tok-app \
    --cap-add IPC_LOCK --ulimit memlock=-1 \
    -v tok-conf:/etc/tok:ro -v tok-cred-vaultsvc:/run/secrets:ro \
    xogtatech/artio-custody-vaultsvc \
    -addr 0.0.0.0:8443 -admin-addr 0.0.0.0:9464 -dev-allow-plaintext \
    -vault-addr http://tok-vault:8200 \
    -vault-role-id "$VAULT_RID" "${VAULTSVC_SECRETS[@]}" \
    -principals /etc/tok/vault-principals.json "$@" >/dev/null
  docker network connect tok-data tok-vaultsvc
  docker network connect tok-secrets tok-vaultsvc
  docker start tok-vaultsvc >/dev/null
  for _ in $(seq 1 30); do
    docker logs tok-vaultsvc 2>&1 | grep -q 'vault service listening' && break
    sleep 1
  done
  docker logs tok-vaultsvc 2>&1 | grep 'DEKs loaded' | tail -1 | grep -oE '"versions":\[[^]]*\],"current":[0-9]+' | sed 's/^/   loaded: /' || true
}
# Every card in <pans.json> detokenises, through the gateway, to itself.
# The settlement principal takes 10 tokens a call, so this asks in tens.
same_cards() { # same_cards <pans.json> <tokens.json> <label>
  python3 - "$1" "$2" "$3" "$G" "$SETTLEMENT" <<'PY'
import json, sys, time, urllib.request
pans = json.load(open(sys.argv[1]))['pans']
toks = json.load(open(sys.argv[2]))['tokens']
label, gw, auth = sys.argv[3], sys.argv[4], sys.argv[5].split(': ', 1)[1]
want = dict(zip(toks, pans)); got = {}
for i in range(0, len(toks), 10):
    req = urllib.request.Request(gw + '/v1/detokenize', method='POST',
        data=json.dumps({'tokens': toks[i:i + 10]}).encode(),
        headers={'Authorization': auth, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req) as r:
        for e in json.load(r)['entries']:
            got[e['token']] = e['pan']
    time.sleep(0.15)   # inside the principal's rate
same = sum(1 for t in toks if got.get(t) == want[t])
print(f'   {label}: {same}/{len(toks)} cards come back unchanged')
sys.exit(0 if same == len(toks) else 1)
PY
}

say "seed: 100 cards tokenised under DEK v1"
cards 0 100 > /tmp/dek-pans-1.json
curl -s -X POST "$G/v1/tokenize" -H "$CHECKOUT" -H 'Content-Type: application/json' \
  -d @/tmp/dek-pans-1.json -o /tmp/dek-tokens-1.json -w '   HTTP %{http_code}\n'
ok "vault rows by DEK version: $(by_version)"

say "write DEK v2 to Vault: a new KV version is the new key"
docker exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN="$ROOT_TOKEN" tok-vault \
  vault kv put secret/tokenization/dek key="$(openssl rand -hex 32)" >/dev/null
ok "dek now has 2 versions; the running service still holds v1 alone"

say "vault service restarted with v1 and v2: new cards sealed under v2"
vaultsvc_with -dek-versions 1,2
cards 1000 50 > /tmp/dek-pans-2.json
curl -s -o /dev/null -X POST "$G/v1/tokenize" -H "$CHECKOUT" -H 'Content-Type: application/json' \
  -d @/tmp/dek-pans-2.json -w '   50 more cards: HTTP %{http_code}\n'
ok "vault rows by DEK version: $(by_version)"

say "rotate: vaultsvc -rotate-dek re-encrypts the v1 rows under v2, online"
name="dek-rot-$$"
docker create --name "$name" --network tok-data \
  --cap-add IPC_LOCK --ulimit memlock=-1 -v tok-cred-vaultsvc:/run/secrets:ro \
  xogtatech/artio-custody-vaultsvc \
  -vault-addr http://tok-vault:8200 -vault-role-id "$VAULT_RID" "${VAULTSVC_SECRETS[@]}" \
  -dek-versions 1,2 -rotate-dek -rotate-from 1 -rotate-operator testenv-rehearsal \
  -rotate-verify 200 >/dev/null
docker network connect tok-secrets "$name"
set +e
docker start -a "$name" 2>/tmp/dek-rotate.err | sed 's/^/   /'
code=${PIPESTATUS[0]}
set -e
docker rm -f "$name" >/dev/null 2>&1
if [ "$code" != 0 ]; then
  tail -5 /tmp/dek-rotate.err | sed 's/^/   /'
  echo "   RESULT: rotation failed (exit $code)"; exit 1
fi
ok "vault rows by DEK version: $(by_version)"

say "every card still detokenises to the same number, under v2"
same_cards /tmp/dek-pans-1.json /tmp/dek-tokens-1.json "cards from before the rotation"

say "retire v1: the vault service restarted with v2 alone"
vaultsvc_with -dek-versions 2
if same_cards /tmp/dek-pans-1.json /tmp/dek-tokens-1.json "with v1 unloaded"; then
  echo "   RESULT: DEK rotated, every card preserved"
else
  echo "   RESULT: CARDS LOST"; exit 1
fi
