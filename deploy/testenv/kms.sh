#!/usr/bin/env bash
# k_index and the DEK kept in a KMS, against a real one.
#
#   make dr-up test-kms        # Vault Transit
#   make dr-up test-ranger     # Ranger KMS, with Kerberos and Ranger's policies
#
# hmacsvc, vaultsvc, tokenize and rotate run on this machine against the DR pair,
# with a second vaultsvc reading the standby. An installed vault, its keys in
# Vault's KV, moves to the KMS with no row and no token changed; refuses every
# wrong file; does all its work while the KMS is down but does not start; rotates
# the DEK and then k_index; and fails over. The failover promotes the standby,
# so `make dr-up` again afterwards.
#
# KMS=<name> is a file of artio-keyring's module kms, testenv/<name>.sh, which
# starts the KMS and holds all that is particular to it.
set -euo pipefail
cd "$(dirname "$0")/../.."

PRIMARY=${PRIMARY:-tok-pg-dr-primary}
STANDBY=${STANDBY:-tok-pg-dr-standby}
PORT=${PORT:-55543}
PORT_STANDBY=${PORT_STANDBY:-55544}
VS=${VS:-18581} VS_STANDBY=${VS_STANDBY:-18582} TOK=${TOK:-18583}
KV=${KV:-artio-custody-kms-test-kv} KV_PORT=${KV_PORT:-18584}
PARTITIONS=8
GATEWAY=gateway-to-vault-credential-000001 # a made-up credential, in principals.json below

W=$(mktemp -d)
umask 077
die() { echo "FAIL $*" >&2; for f in "$W"/*.log; do echo "-- $f"; tail -n 15 "$f"; done >&2 || true; exit 1; }
say() { printf '\n== %s\n' "$*"; }
PIDS=()
stop() { [ ${#PIDS[@]} -eq 0 ] || kill "${PIDS[@]}" 2>/dev/null || true; wait 2>/dev/null || true; PIDS=(); }

# shellcheck disable=SC2034 # read by the file sourced below
KMS_KEYS=(custody-index custody-dek)
# shellcheck disable=SC2034
KMS_GRANTS=(
  "custodian custody-index create" "custodian custody-dek create" "custodian custody-dek open" # to wrap again
  "hmac custody-index open" "vault custody-dek open"
  "rotate custody-index open" "rotate custody-dek open"
)
KMSDIR=$(cd keycustody && go mod download && go list -m -f '{{.Dir}}' github.com/xogtatech/artio-keyring/kms)
# shellcheck source=/dev/null # in the module cache
. "$KMSDIR/testenv/${KMS:-vault}.sh"
trap 'stop; kms_stop; docker rm -f "$KV" >/dev/null 2>&1 || true; docker exec "$PRIMARY" dropdb -U postgres --if-exists --force "${DB:-none}" >/dev/null 2>&1 || true; rm -rf "$W"' EXIT

say "$KMS_NAME, and the Vault that holds the keys now"
kms_start
KDEK=$(kms_name custody-dek) KIDX=$(kms_name custody-index)
openssl rand -hex 16 > "$W/kv-token"
docker rm -f "$KV" >/dev/null 2>&1 || true
docker run -d --name "$KV" --cap-add IPC_LOCK -p "127.0.0.1:$KV_PORT:8200" -e "VAULT_DEV_ROOT_TOKEN_ID=$(cat "$W/kv-token")" \
  hashicorp/vault@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6 \
  server -dev -dev-tls -dev-tls-cert-dir=/tmp -dev-tls-san=127.0.0.1 -dev-listen-address=0.0.0.0:8200 >/dev/null
for _ in $(seq 1 60); do
  docker cp "$KV:/tmp/vault-ca.pem" "$W/kv-ca.pem" >/dev/null 2>&1 &&
    curl -sf --cacert "$W/kv-ca.pem" "https://127.0.0.1:$KV_PORT/v1/sys/health" >/dev/null && break; sleep 0.5
done
for s in idx1 dek1; do openssl rand -hex 32 | tr -d '\n' > "$W/$s"; done
kv() { docker exec -i -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/tmp/vault-ca.pem -e "VAULT_TOKEN=$(cat "$W/kv-token")" "$KV" vault "$@" >/dev/null; }
kv kv put secret/tokenization/k_index key=- < "$W/idx1"
kv kv put secret/tokenization/dek key=- < "$W/dek1"

say "the programs"
mkdir "$W/bin" "$W/shards"
for p in hmacsvc/cmd/hmacsvc vaultsvc/cmd/vaultsvc tokenizesvc/cmd/tokenize rotatesvc/cmd/rotate keycustody/cmd/tok-keys core/cmd/shardinit core/cmd/schemagen; do
  (cd "${p%%/*}" && go build -o "$W/bin/${p##*/}" "./${p#*/}")
done
"$W/bin/shardinit" -dir "$W/shards" -partitions "$PARTITIONS" >/dev/null
DB="kms_$(date +%s)"
docker exec "$PRIMARY" createdb -U postgres "$DB"
for s in "" _v2; do "$W/bin/schemagen" -partitions "$PARTITIONS" -suffix "$s" | docker exec -i "$PRIMARY" psql -U postgres -d "$DB" -q -v ON_ERROR_STOP=1 >/dev/null; done
docker exec "$PRIMARY" psql -U postgres -d "$DB" -q -c 'DROP TABLE delta_watermark_v2'
sql() { docker exec "$PRIMARY" psql -U postgres -d "$DB" -Atc "$1"; }
dsn() { echo "postgres://postgres:dev@127.0.0.1:$1/$DB?sslmode=disable&pool_max_conns=16"; }
dsn "$PORT" > "$W/dsn"; dsn "$PORT_STANDBY" > "$W/dsn-standby"
printf 'tokenize-service-store-credential-01' > "$W/credential"
cat > "$W/principals.json" <<'JSON'
{"tokenize-service-store-credential-01": {"Name": "tokenize-svc", "Capabilities": ["vault:store"], "MaxRows": 1000},
 "gateway-to-vault-credential-000001": {"Name": "gateway", "Capabilities": ["vault:fetch"], "MaxRows": 1000, "CDEAttested": true}}
JSON
ID=$(sql 'SELECT vault_id FROM custody_vault')

# Two custodies: the Vault KV the keys are in now, and the KMS. HMACKEYS and the
# like are what each program is given; as <who> is a KMS identity's environment.
KEYS=$W/keys; mkdir "$KEYS"
KVARGS=(-vault-addr "https://127.0.0.1:$KV_PORT" -vault-ca-cert "$W/kv-ca.pem" -vault-token-file "$W/kv-token")
as() { cat "$W/$1.env"; }
present() { WHO_HMAC=/dev/null WHO_VAULT=/dev/null; HMACKEYS=("${KVARGS[@]}"); VAULTKEYS=("${KVARGS[@]}"); }
in_kms() { # in_kms [<keys dir>]
  WHO_HMAC=$W/hmac.env WHO_VAULT=$W/vault.env
  HMACKEYS=(-key-custody "$KMS_NAME" -wrapped-keys "${1:-$KEYS}" -kms-key-index "$KIDX" -vault-id "$ID")
  VAULTKEYS=(-key-custody "$KMS_NAME" -wrapped-keys "${1:-$KEYS}" -kms-key-dek "$KDEK")
}
DEV=(-dev-allow-unprotected-memory)
SOCK=$W/h.sock
hmacsvc() { # shellcheck disable=SC2046
  exec env $(cat "$WHO_HMAC") "$W/bin/hmacsvc" -socket "$SOCK" "${DEV[@]}" "${HMACKEYS[@]}" "$@" > "$W/hmacsvc.log" 2>&1; }
vaultsvc() { # vaultsvc <name> <port> <dsn file> <flag>...
  local name=$1 port=$2 db=$3; shift 3
  # shellcheck disable=SC2046
  exec env $(cat "$WHO_VAULT") "$W/bin/vaultsvc" -addr "127.0.0.1:$port" -dsn-file "$db" -principals "$W/principals.json" \
    "${DEV[@]}" -dev-allow-plaintext "${VAULTKEYS[@]}" "$@" > "$W/$name.log" 2>&1; }
tokenize() { # tokenize <dsn file> <shards> <flag>...
  local db=$1 shards=$2; shift 2
  exec "$W/bin/tokenize" -addr "127.0.0.1:$TOK" -dsn-file "$db" -hmac-socket "$SOCK" -shard-dir "$shards" -partitions "$PARTITIONS" \
    -vault-endpoint "http://127.0.0.1:$VS" -vault-credential-file "$W/credential" -allow-loopback-http -dev-allow-plaintext "$@" > "$W/tokenize.log" 2>&1; }
up() { local want=$1 log=$2 pid=$3
  for _ in $(seq 1 100); do grep -qF "$want" "$log" 2>/dev/null && return; kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done; die "$log never said '$want'"; }
start() { # start [<hmacsvc flags> -- <vaultsvc flags> -- <tokenize flags>]
  local part=0 a h=() v=() t=()
  for a in "$@"; do if [ "$a" = -- ]; then part=$((part + 1)); continue; fi
    case $part in 0) h+=("$a") ;; 1) v+=("$a") ;; *) t+=("$a") ;; esac; done
  : > "$W/hmacsvc.log"; : > "$W/vaultsvc.log"; : > "$W/tokenize.log"
  (hmacsvc ${h[@]+"${h[@]}"}) & PIDS+=($!); up "listening" "$W/hmacsvc.log" $!
  (vaultsvc vaultsvc "$VS" "$DSNFILE" ${v[@]+"${v[@]}"}) & PIDS+=($!); up "vault service listening" "$W/vaultsvc.log" $!
  (tokenize "$DSNFILE" "$SHARDS" ${t[@]+"${t[@]}"}) & PIDS+=($!); up "tokenize service listening" "$W/tokenize.log" $!
}
DSNFILE=$W/dsn SHARDS=$W/shards
refuses() { # refuses <what the log must say> <log> <command>...
  local want=$1 log="$W/$2.log" pid; shift 2
  ("$@") & pid=$!
  for _ in $(seq 1 120); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
  if kill -0 "$pid" 2>/dev/null; then kill "$pid"; die "started, and should refuse: $want"; fi
  wait "$pid" && die "exited 0, and should refuse: $want"
  grep -qF -- "$want" "$log" || die "refused without saying '$want'"
  echo "   refused: $want"
}
tokkeys() { # tokkeys <command> <key> <version> <dir> [<flag>...]
  local cmd=$1 key=$2 ver=$3 dir=$4 k; shift 4
  k=(-kms-key-dek "$KDEK"); [ "$key" = dek ] || k=(-kms-key-index "$KIDX")
  # shellcheck disable=SC2046
  env $(as custodian) "$W/bin/tok-keys" "$cmd" -key "$key" -version "$ver" -vault-id "$ID" -key-custody "$KMS_NAME" \
    -wrapped-keys "$dir" "${k[@]}" "${DEV[@]}" "$@" >/dev/null 2>>"$W/tok-keys.log" || die "tok-keys $cmd $key $ver"
}
cards() { # cards <first> <count>: Luhn-valid test numbers, as {"pans":[...]}
  python3 - "$1" "$2" <<'PY'
import json, sys
def luhn(b):
    s = 0
    for i, c in enumerate(reversed(b)):
        x = int(c)
        if i % 2 == 0:
            x = x * 2 - 9 if x > 4 else x * 2
        s += x
    return str((10 - s % 10) % 10)
f, n = int(sys.argv[1]), int(sys.argv[2])
print(json.dumps({"pans": [('4%014d' % i) + luhn('4%014d' % i) for i in range(f, f + n)]}))
PY
}
issue() { curl -sf "http://127.0.0.1:$TOK/v1/tokenize" -H 'content-type: application/json' -d @- | jq -c .tokens; }
same_tokens() { # the service still knows every card by the token it had
  [ "$(curl -sf "http://127.0.0.1:$TOK/v1/lookup" -H 'content-type: application/json' -d "$CARDS" | jq -c .tokens)" = "$TOKENS" ] || die "a card has another token, or none"; }
same_cards() { # same_cards <port>: and every token opens to its card
  local got
  got=$(curl -sf "http://127.0.0.1:$1/v1/fetch" -H "authorization: Bearer $GATEWAY" -H 'content-type: application/json' \
    -d "{\"tokens\":$TOKENS}" | jq -c --argjson t "$TOKENS" '(.entries | map({(.token): .pan}) | add) as $m | {pans: [$t[] | $m[.]]}') || die "fetching on :$1"
  [ "$got" = "$(jq -c . <<<"$CARDS")" ] || die "a token on :$1 does not open to its card"; }
rows() { sql "SELECT md5(string_agg(t.x, ',' ORDER BY t.x)) FROM (SELECT v::text x FROM vault v UNION ALL SELECT p::text FROM pan_index p) t"; }

say "an installed vault, its keys in Vault's KV"
# A failover signals a service that is still starting: here vaultsvc, held at the
# DEK it asks a Vault for.
present
(HMACKEYS=("${KVARGS[@]}"); VAULTKEYS=(-vault-addr "https://192.0.2.1:8200" -vault-token-file "$W/kv-token"); vaultsvc vaultsvc "$VS" "$DSNFILE") & early=$!
sleep 1.5; pkill -HUP -f "$W/bin/vaultsvc -addr 127.0.0.1:$VS " || die "nothing to signal"
sleep 1; pgrep -f "$W/bin/vaultsvc -addr 127.0.0.1:$VS " >/dev/null || die "SIGHUP ended a vaultsvc that was starting"
pkill -f "$W/bin/vaultsvc -addr 127.0.0.1:$VS "; wait "$early" 2>/dev/null || true
start -- --
CARDS=$(cards 0 40); TOKENS=$(issue <<<"$CARDS")
same_tokens; same_cards "$VS"
stop; before=$(rows)

say "moved to the KMS"
FROM=(-from-vault-addr "https://127.0.0.1:$KV_PORT" -from-vault-ca-cert "$W/kv-ca.pem" -from-vault-token-file "$W/kv-token")
tokkeys move k_index 1 "$KEYS" "${FROM[@]}"
tokkeys move dek 1 "$KEYS" "${FROM[@]}"
matches() { # matches <key> <version> <dir> <service>: with the service's own identity
  local k=(-kms-key-dek "$KDEK"); [ "$1" = dek ] || k=(-kms-key-index "$KIDX")
  # shellcheck disable=SC2046
  env $(as "$4") "$W/bin/tok-keys" match -key "$1" -version "$2" -vault-id "$ID" -key-custody "$KMS_NAME" -wrapped-keys "$3" "${k[@]}" \
    "${DEV[@]}" "${FROM[@]}" 2>>"$W/tok-keys.log"
}
matches k_index 1 "$KEYS" hmac | sed 's/^/   /' || die "k_index did not match"
matches dek 1 "$KEYS" vault | sed 's/^/   /' || die "the DEK did not match"
opens_as() { # shellcheck disable=SC2046
  env $(as "$1") "$W/bin/tok-keys" open -key dek -version 1 -vault-id "$ID" -key-custody "$KMS_NAME" -wrapped-keys "$KEYS" -kms-key-dek "$KDEK" "${DEV[@]}" 2>>"$W/tok-keys.log"; }
opens_as vault | sed 's/^/   /' || die "vaultsvc's identity does not open the DEK"
opens_as hmac && die "hmacsvc's identity opened the DEK"
CHANGED=$W/changed; mkdir "$CHANGED"; tokkeys new dek 1 "$CHANGED"
matches dek 1 "$CHANGED" vault && die "matched another key"
echo garbage > "$CHANGED/k_index.1"; matches k_index 1 "$CHANGED" hmac && die "matched garbage"
matches dek 2 "$KEYS" vault && die "matched a version there is none of"
matches k_index 1 "$KEYS" vault && die "vaultsvc's identity opened k_index"
docker rm -f "$KV" >/dev/null # nothing reads it again
in_kms; start -- --
(vaultsvc standby "$VS_STANDBY" "$W/dsn-standby") & PIDS+=($!); up "vault service listening" "$W/standby.log" $!
same_tokens; same_cards "$VS"; same_cards "$VS_STANDBY"
[ "$before" = "$(rows)" ] || die "a row changed"
grep -q 'key check: opens rows' "$W/vaultsvc.log" || die "the DEK was not checked against rows"
grep -q '"result":"matches"' "$W/tokenize.log" || die "k_index was not checked"
kms_audited "$W/hmacsvc.log"; kms_audited "$W/vaultsvc.log"
echo "   the same tokens and cards, on the primary and the standby; no row changed; both keys checked and on the KMS's log"

say "the KMS down for longer than a login to it lasts"
kms_pause
asked=$(cat "$W/hmacsvc.log" "$W/vaultsvc.log" "$W/standby.log" | grep -c 'key custody')
sleep 12 # the Vault login's token lives ten seconds
same_tokens; same_cards "$VS"; same_cards "$VS_STANDBY"
new=$(cards 1000 5 | issue); [ "$(jq length <<<"$new")" = 5 ] || die "no new tokens while the KMS is down"
[ "$(cat "$W/hmacsvc.log" "$W/vaultsvc.log" "$W/standby.log" | grep -c 'key custody')" = "$asked" ] || die "a service asked the KMS for something"
echo "   cards are still tokenized and detokenized, on the standby too; no service asks the KMS for anything"
stop
refuses "opening k_index v1" hmacsvc hmacsvc
refuses "opening dek v1" vaultsvc vaultsvc vaultsvc "$VS" "$DSNFILE"
kms_resume

say "wrong files and identities"
BAD=$W/bad; mkdir "$BAD"
cp -f "$KEYS/k_index.1" "$BAD/dek.1"; in_kms "$BAD"
refuses "wrapped for something else" vaultsvc vaultsvc vaultsvc "$VS" "$DSNFILE"
sed 's/\.k_index\./.dek./' "$KEYS/k_index.1" > "$W/x"; cp -f "$W/x" "$BAD/dek.1"
refuses "opening dek v1" vaultsvc vaultsvc vaultsvc "$VS" "$DSNFILE" -kms-key-dek "$KIDX"
cp -f "$W/dek1" "$BAD/dek.1"
refuses "not a wrapped key" vaultsvc vaultsvc vaultsvc "$VS" "$DSNFILE"
OTHER=$W/other; mkdir "$OTHER"; tokkeys new dek 1 "$OTHER"; tokkeys new k_index 1 "$OTHER"; in_kms "$OTHER"
refuses "it is not the key that sealed them" vaultsvc vaultsvc vaultsvc "$VS" "$DSNFILE"
(hmacsvc) & PIDS+=($!); up listening "$W/hmacsvc.log" $!
refuses "this is not the k_index the index was built with" tokenize tokenize "$DSNFILE" "$SHARDS"
stop
in_kms; WHO_VAULT=$W/hmac.env
refuses "$KMS_DENIED" vaultsvc vaultsvc vaultsvc "$VS" "$DSNFILE"
in_kms

say "the KMS key rolls over"
kms_rollover custody-dek
start -- --; same_cards "$VS"; stop
cp -f "$KEYS/dek.1" "$W/x"; tokkeys rewrap dek 1 "$KEYS"
cmp -s "$W/x" "$KEYS/dek.1" && die "wrapping again changed nothing"
start -- --; same_cards "$VS"; stop
echo "   the DEK opens as wrapped before it, and wrapped again after it"

say "the DEK rotates online"
tokkeys new dek 2 "$KEYS"
start -- -dek-versions 1,2 --
(vaultsvc rotate-dek 0 "$DSNFILE" -dek-versions 1,2 -rotate-dek -rotate-from 1 -rotate-operator test) || die "rotating the DEK"
same_cards "$VS"
stop
[ "$(sql 'SELECT string_agg(DISTINCT dek_version::text, $$,$$) FROM vault')" = 2 ] || die "rows are left under DEK v1"
start -- -dek-versions 2 --
same_tokens; same_cards "$VS"
stop
OLD=$W/old; mkdir "$OLD"; cp "$KEYS/dek.1" "$KEYS/k_index.1" "$OLD"; in_kms "$OLD" # dek.2 was not brought
refuses "a row is recorded under DEK v2, above v1" vaultsvc vaultsvc vaultsvc "$VS" "$DSNFILE"
in_kms
echo "   every card opens under DEK v2 alone, by the token it had"

say "k_index rotates online"
tokkeys new k_index 2 "$KEYS"
rotate() {
  local phase=$1; shift
  # shellcheck disable=SC2046
  env $(as rotate) "$W/bin/rotate" "$phase" -dsn-file "$W/dsn" -partitions "$PARTITIONS" "${DEV[@]}" -shard-dir "$W/shards" "$@" 2>"$W/rotate.log" || die "rotate $phase"; }
ROT=(-k2-version 2 -dek-versions 2 -key-custody "$KMS_NAME" -wrapped-keys "$KEYS" -kms-key-index "$KIDX" -kms-key-dek "$KDEK")
mark=$(rotate watermark)
start -key-version 1 -dual-write-versions 2 -- -dek-versions 2 -- -dual-write-table pan_index_v2 -dual-write-key-version 2
later=$(cards 2000 5); latertok=$(issue <<<"$later")
rotate build "${ROT[@]}" -watermark "$mark"
rotate verify "${ROT[@]}" -sample 40 >/dev/null
# Not a clean stop, which compacts, and a compaction writes over the shards that
# build left for the swap. rotate.sh ends it the same way.
pkill -9 -f "$W/bin/tokenize" || true
stop
rotate swap "${ROT[@]}" -sample 40 -yes
rotate smoke "${ROT[@]}" -sample 40 >/dev/null
(hmacsvc -key-version 1) & PIDS+=($!); up listening "$W/hmacsvc.log" $!
refuses "this is not the k_index the index was built with" tokenize tokenize "$DSNFILE" "$SHARDS"
stop
start -key-version 2 -- -dek-versions 2 --
same_tokens; same_cards "$VS"
CARDS=$later TOKENS=$latertok same_tokens
stop
echo "   every card has the token it had, under k_index v2 alone"

say "a failover while the KMS is down"
start -key-version 2 -- -dek-versions 2 --
(vaultsvc standby "$VS_STANDBY" "$W/dsn-standby" -dek-versions 2) & PIDS+=($!); up "vault service listening" "$W/standby.log" $!
kms_pause
docker stop -t 5 "$PRIMARY" >/dev/null
docker exec "$STANDBY" psql -U postgres -Atc 'SELECT pg_promote()' | grep -qx t || die "the standby was not promoted"
same_cards "$VS_STANDBY"
echo "   the vault service on the standby detokenizes through it"
# The two that hold a key stay up: vaultsvc follows its database, hmacsvc has
# none. tokenize holds no key, and restarts.
cp "$W/dsn-standby" "$W/dsn"
kill -HUP "$(pgrep -f "$W/bin/vaultsvc -addr 127.0.0.1:$VS " | head -1)"
up "SIGHUP: on the database" "$W/vaultsvc.log" "${PIDS[1]}"
same_cards "$VS"
pkill -f "$W/bin/tokenize" || true
sleep 1; : > "$W/tokenize.log"
(tokenize "$W/dsn" "$W/shards" -dev-allow-unreplicated) & PIDS+=($!); up "tokenize service listening" "$W/tokenize.log" $!
same_tokens
new=$(cards 3000 5 | issue); [ "$(jq length <<<"$new")" = 5 ] || die "no new tokens on the promoted side"
echo "   on the promoted database every card has its token and opens, and new ones are taken, with the KMS still down"
stop
refuses "opening dek v2" vaultsvc vaultsvc vaultsvc "$VS" "$DSNFILE" -dek-versions 2
kms_resume
start -key-version 2 -- -dek-versions 2 -- -dev-allow-unreplicated
same_tokens; same_cards "$VS"
stop

if grep -qF -e "$(cat "$W/idx1")" -e "$(cat "$W/dek1")" "$W"/*.log; then die "a log holds a key"; fi
say "passed"
