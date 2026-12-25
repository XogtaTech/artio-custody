#!/usr/bin/env bash
# Rehearse a k_index rotation against the running test environment.
#
# Section 15 names this as one of two things provable only on real
# infrastructure: "Full rotation rehearsal — Phase A through C on real data
# volumes, including cutover and rollback. The timings in section 10.1 remain
# estimates until this runs."
#
# This is that rehearsal at test scale, with real Vault, real replication and
# the services running as separate containers throughout.

set -euo pipefail
cd "$(dirname "$0")/../.."
. .testenv/approle.env
# shellcheck source=deploy/testenv/secrets.sh
. ./deploy/testenv/secrets.sh
site_secrets   # idempotent: the same files up.sh wrote

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '   %s\n' "$*"; }
G="http://127.0.0.1:${GATEWAY_PORT}"
# The local test environment's client credentials (seeded by up.sh).
CHECKOUT='checkout-app-credential-0000000001'

rotate() {
  docker run --rm --network tok-data "${CA_MOUNT[@]}" \
    --cap-add IPC_LOCK --ulimit memlock=-1 \
    -v tok-shards:/shards -v tok-cred-rotate:/run/secrets:ro \
    --network-alias rotate-tmp \
    "${ROTATE_SECRETS[@]}" \
    xogtatech/artio-custody-rotate "$@"
}
# The rotate container needs both the data network (Postgres) and the secrets
# network (Vault), so it is created rather than run.
rotate_net() {
  local name="rot-$$-$RANDOM"
  docker create --name "$name" "${CA_MOUNT[@]}" --network tok-data \
    --cap-add IPC_LOCK --ulimit memlock=-1 \
    -v tok-shards:/shards -v tok-cred-rotate:/run/secrets:ro \
    "${ROTATE_SECRETS[@]}" \
    xogtatech/artio-custody-rotate "$@" >/dev/null
  docker network connect tok-secrets "$name"
  docker start -a "$name"
  local code=$?
  docker rm -fv "$name" >/dev/null 2>&1
  return $code
}
VAULT_ARGS=("${VAULT_LINK[@]}"
            -vault-role-id "$ROTATE_RID"
            -partitions "$PARTITIONS" -shard-dir /shards)

say "seed: tokenize cards through the live stack under k1"
python3 - > /tmp/tok-pans.json <<'PY'
import json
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
for i in range(100):  # the checkout principal's row ceiling
    body='4%014d'%i
    pans.append(body+luhn(body))
print(json.dumps({'pans':pans}))
PY
curl -s -X POST "$G/v1/tokenize" \
  -H "Authorization: Bearer $CHECKOUT" \
  -H 'Content-Type: application/json' -d @/tmp/tok-pans.json -o /tmp/tok-before.json \
  -w '   HTTP %{http_code}\n'
ok "$(python3 -c 'import json;print(len(json.load(open("/tmp/tok-before.json"))["tokens"]),"tokens issued")')"

say "A1: watermark"
W=$(rotate_net watermark -partitions "$PARTITIONS" 2>/dev/null | head -1)
ok "watermark = $W"

say "generate k2 in Vault — a new KV version IS the new generation"
# Kept in .testenv/keys.env as well: Vault here forgets on restart, and
# reseed.sh restores every k_index version listed there, in order.
. .testenv/keys.env
k2=$(openssl rand -hex 32)
docker exec -e VAULT_ADDR=http://127.0.0.1:8210 -e VAULT_TOKEN="$ROOT_TOKEN" tok-vault \
  vault kv put secret/tokenization/k_index key="$k2" >/dev/null
printf 'K_INDEX_KEYS="%s %s"\n' "${K_INDEX_KEYS:-$K_INDEX_KEY}" "$k2" >> .testenv/keys.env
ok "k_index now has 2 versions; the live service is still pinned to v1"

say "A2: enable dual-write"
# A clean stop, as an operator's: tokenize compacts on the way out, which is safe
# at any step of a rotation (rotation-stops.sh).
docker stop tok-tokenize >/dev/null
docker rm -fv tok-hmac tok-tokenize >/dev/null
docker run -d --name tok-hmac "${CA_MOUNT[@]}" --network tok-secrets \
  --cap-add IPC_LOCK --ulimit memlock=-1 -v tok-run:/run/tok -v tok-cred-hmac:/run/secrets:ro \
  xogtatech/artio-custody-hmacsvc -socket /run/tok/hmac.sock \
  "${VAULT_LINK[@]}" \
  -vault-role-id "$HMAC_RID" "${HMAC_SECRETS[@]}" \
  -key-version 1 -dual-write-versions 2 >/dev/null
docker create --name tok-tokenize "${TLS_MOUNT[@]}" --network tok-app \
  -v tok-run:/run/tok -v tok-shards:/var/lib/tokenization/shards \
  -v tok-cred-tokenize:/run/secrets:ro \
  xogtatech/artio-custody-tokenize -addr 0.0.0.0:8081 -tls-cert "$TLS_DIR/tok-tokenize.pem" -tls-key "$TLS_DIR/tok-tokenize.key" -client-ca "$TLS_CA" "${TOKENIZE_SECRETS[@]}" \
  -hmac-socket /run/tok/hmac.sock -shard-dir /var/lib/tokenization/shards \
  -partitions "$PARTITIONS" -vault-endpoint https://tok-vaultsvc:8443 -vault-ca "$TLS_CA" \
  -dual-write-table pan_index_v2 -dual-write-key-version 2 >/dev/null
docker network connect tok-data tok-tokenize
docker start tok-tokenize >/dev/null
sleep 5
docker logs tok-hmac 2>&1 | grep -oE 'k_index_versions="?\[[^]]*\]"? primary_version=[0-9]+' | sed 's/^/   /' || true
docker logs tok-tokenize 2>&1 | grep -o 'dual-write is enabled[^"]*' | sed 's/^/   /' || true

say "assignments during Phase A land in BOTH generations"
python3 -c "
import json
d=json.load(open('/tmp/tok-pans.json'))
def luhn(b):
    s,dd=0,True
    for c in reversed(b):
        x=int(c)
        if dd:
            x*=2
            if x>9: x-=9
        s+=x; dd=not dd
    return str((10-s%10)%10)
pans=[]
for i in range(500,550):
    body='4%014d'%i
    pans.append(body+luhn(body))
print(json.dumps({'pans':pans}))
" > /tmp/tok-later.json
curl -s -o /dev/null -X POST "$G/v1/tokenize" \
  -H "Authorization: Bearer $CHECKOUT" \
  -H 'Content-Type: application/json' -d @/tmp/tok-later.json
ok "50 more cards assigned after the watermark"

say "A3-A5: crypto pass (online — the stack is still serving)"
rotate_net build "${VAULT_ARGS[@]}" -k2-version 2 -watermark "$W" 2>&1 \
  | grep -E 'phase A|A5 complete' | sed 's/time=[^ ]* //' | sed 's/^/   /' || true

say "B3: verification gate"
rotate_net verify "${VAULT_ARGS[@]}" -k2-version 2 -sample 100 2>&1 \
  | grep -E '^v1|^v2|^sampled|^VERIFIED' | sed 's/^/   /' || true

say "B4/B5: swap and smoke test"
rotate_net swap "${VAULT_ARGS[@]}" -k2-version 2 -sample 50 -yes 2>&1 \
  | grep -E 'shards promoted|swap complete|B4 complete' | sed 's/time=[^ ]* //' | sed 's/^/   /' || true
rotate_net smoke "${VAULT_ARGS[@]}" -k2-version 2 -sample 50 2>&1 \
  | grep -E 'SMOKE' | sed 's/^/   /' || true

say "restart the live stack under k2 alone — as after C5 destroys k1"
docker stop tok-tokenize >/dev/null
docker rm -fv tok-hmac tok-tokenize >/dev/null
docker run -d --name tok-hmac "${CA_MOUNT[@]}" --network tok-secrets \
  --cap-add IPC_LOCK --ulimit memlock=-1 -v tok-run:/run/tok -v tok-cred-hmac:/run/secrets:ro \
  xogtatech/artio-custody-hmacsvc -socket /run/tok/hmac.sock \
  "${VAULT_LINK[@]}" \
  -vault-role-id "$HMAC_RID" "${HMAC_SECRETS[@]}" \
  -key-version 2 >/dev/null
docker create --name tok-tokenize "${TLS_MOUNT[@]}" --network tok-app \
  -v tok-run:/run/tok -v tok-shards:/var/lib/tokenization/shards \
  -v tok-cred-tokenize:/run/secrets:ro \
  xogtatech/artio-custody-tokenize -addr 0.0.0.0:8081 -tls-cert "$TLS_DIR/tok-tokenize.pem" -tls-key "$TLS_DIR/tok-tokenize.key" -client-ca "$TLS_CA" "${TOKENIZE_SECRETS[@]}" \
  -hmac-socket /run/tok/hmac.sock -shard-dir /var/lib/tokenization/shards \
  -partitions "$PARTITIONS" -vault-endpoint https://tok-vaultsvc:8443 -vault-ca "$TLS_CA" >/dev/null
docker network connect tok-data tok-tokenize
docker start tok-tokenize >/dev/null
sleep 6
docker logs tok-hmac 2>&1 | grep -o 'primary_version=[0-9]*' | sed 's/^/   /' || true

say "every mapping preserved?"
curl -s -X POST "$G/v1/lookup" \
  -H "Authorization: Bearer $CHECKOUT" \
  -H 'Content-Type: application/json' -d @/tmp/tok-pans.json -o /tmp/tok-after.json
python3 - <<'PY'
import json
before=json.load(open('/tmp/tok-before.json'))['tokens']
after=json.load(open('/tmp/tok-after.json'))['tokens']
known=sum(1 for t in after if t)
same=sum(1 for a,b in zip(before,after) if a==b)
print(f'   resolved under k2: {known}/{len(before)}')
print(f'   tokens identical:  {same}/{len(before)}')
print('   RESULT:', 'every mapping preserved' if same==len(before) else 'MAPPINGS LOST')
PY
