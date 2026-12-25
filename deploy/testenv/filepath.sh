#!/usr/bin/env bash
# End-to-end and adversarial tests for the SEPARATED file paths.
#
# The parser is its own process now (design section 4, taken one step further):
# it parses the hostile parquet/avro, speaks a key/value request to the engine,
# and holds nothing — no key, no shards, no database. This suite proves both that
# it works and that a parser compromise reaches nothing of value.
#
#   ingest:  file --[filetokenize container, app-net only]--> tokenize /v1/batch/tokenize
#   export:  file --[fileexport   container, app-net only]--> vaultsvc /v1/export (sealed back)
#
# Requires the environment from up.sh (which now also builds xogtatech/artio-custody-filetokenize and
# xogtatech/artio-custody-fileexport), with replication healthy.

set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
. .testenv/approle.env
# shellcheck source=deploy/testenv/secrets.sh
. ./deploy/testenv/secrets.sh

G="http://127.0.0.1:${GATEWAY_PORT}"
# The local test environment's client credentials (seeded by up.sh).
SETTLE='settlement-credential-00000000001'
TOKENIZE_URL="https://tok-tokenize:8081"
VAULT_URL="https://tok-vaultsvc:8443"

WORK="$(mktemp -d "${HOME}/.tok-filepath.XXXXXX")"
trap 'rm -rf "$WORK"; docker rm -fv tok-filejob tok-exportjob >/dev/null 2>&1' EXIT
chmod 0777 "$WORK"

PASS=0; FAIL=0
say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
pass() { PASS=$((PASS+1)); printf '   \033[32mPASS\033[0m %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); printf '   \033[31mFAIL\033[0m %s\n' "$*"; }

feedgen() { ( cd fileio && GOWORK=off go run ./cmd/feedgen "$@" ); }
envtool() { ( cd core   && GOWORK=off go run ./cmd/envtool "$@" ); }
tok7of()  { feedgen -verify "$1" -column token | python3 -c 'import sys,json
for l in sys.stdin:
    r=json.loads(l)
    if str(r["id"])=="7": print(r["token"])'; }

# The parser client, run as a one-shot container on the APP NETWORK ONLY. No
# data or secrets network, no shard or hmac volume — only the file it reads,
# and, when PARSER_CRED_VOLUME names one, its own credential volume read-only
# at /run/secrets (an inline credential is refused by default).
run_parser() { # image name -- <args...>
  local image="$1"; shift
  local cred=()
  if [ -n "${PARSER_CRED_VOLUME:-}" ]; then cred=(-v "$PARSER_CRED_VOLUME":/run/secrets:ro); fi
  # The tokenize service requires a client certificate; vaultsvc takes the
  # export's bearer credential, so fileexport is given no certificate.
  local vols=("${CA_MOUNT[@]}") tls=(-ca-cert "$TLS_CA")
  case "$image" in *-filetokenize)
    vols+=("${BATCH_CLIENT_MOUNT[@]}"); tls+=("${BATCH_CLIENT_CERT[@]}") ;;
  esac
  docker rm -fv tok-filejob >/dev/null 2>&1
  docker run --rm --name tok-filejob --network tok-app "${vols[@]}" \
    -v "$WORK":/data ${cred[@]+"${cred[@]}"} "$image" "$@" "${tls[@]}" >"$WORK/.job.out" 2>&1
  echo $?
}

# ===========================================================================
say "0. The parser process holds nothing (the point of the split)"
#
# Inspect a parser container's wiring rather than trusting the source. It must be
# on the app network only, and must have no volume carrying keys, shards or the
# hmac socket.
docker create --name tok-filejob --network tok-app -v "$WORK":/data \
  xogtatech/artio-custody-filetokenize -in /data/x -out /data/y -endpoint "$TOKENIZE_URL" >/dev/null 2>&1
nets=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' tok-filejob)
mounts=$(docker inspect -f '{{range .Mounts}}{{.Name}}{{.Source}} {{end}}' tok-filejob)
docker rm -fv tok-filejob >/dev/null 2>&1
case "$nets" in
  *tok-data*|*tok-secrets*) fail "parser is on a privileged network: [$nets]" ;;
  *tok-app*)                pass "parser is on [$nets] — not data, not secrets" ;;
  *)                        fail "parser networks unexpected: [$nets]" ;;
esac
if echo "$mounts" | grep -qE 'tok-run|tok-shards|tok-conf'; then
  fail "parser mounts a key/shard/hmac volume: $mounts"
else
  pass "parser mounts only its data dir — no shards, no hmac socket, no conf"
fi

# ===========================================================================
say "1. File tokenization end to end, through the separated parser"

for fmt in parquet avro; do
  feedgen -out "$WORK/feed.$fmt" -rows 50 || { fail "$fmt: feedgen"; continue; }
  rc=$(run_parser xogtatech/artio-custody-filetokenize -in "/data/feed.$fmt" -out "/data/out.$fmt" -endpoint "$TOKENIZE_URL")
  if [ "$rc" != "0" ]; then
    fail "$fmt: parser exited $rc: $(tail -1 "$WORK/.job.out")"; continue
  fi
  pass "$fmt: 50 rows tokenized via the batch endpoint (parser holds no key)"

  bad=$(feedgen -verify "$WORK/out.$fmt" -column token | python3 -c '
import sys,json
bad=0
for line in sys.stdin:
    t=json.loads(line)["token"]
    if len(t)!=16 or not all(c in "0123456789abcdef" for c in t) or t.startswith("4000000000"): bad+=1
print(bad)')
  [ "$bad" = "0" ] && pass "$fmt: all tokens 16-hex, none PAN-shaped" || fail "$fmt: $bad bad tokens"

  tok7=$(tok7of "$WORK/out.$fmt"); want7=$(printf '4%015d' 7)
  got=$(curl -s -X POST "$G/v1/detokenize" \
        -H "Authorization: Bearer $SETTLE" \
        -H 'Content-Type: application/json' -d "{\"tokens\":[\"$tok7\"]}")
  echo "$got" | grep -q "$want7" \
    && pass "$fmt: row 7 token detokenizes to its original PAN — mapping is real" \
    || fail "$fmt: row 7 did not resolve to $want7: $got"

  run_parser xogtatech/artio-custody-filetokenize -in "/data/feed.$fmt" -out "/data/out2.$fmt" -endpoint "$TOKENIZE_URL" >/dev/null
  [ "$(feedgen -verify "$WORK/out.$fmt" -column token)" = "$(feedgen -verify "$WORK/out2.$fmt" -column token)" ] \
    && pass "$fmt: re-run identical (idempotent)" || fail "$fmt: tokens changed on re-run"
done

# ===========================================================================
say "2. Bulk export end to end, through the separated parser"

envtool -keygen -pub "$WORK/rcpt.pub" -priv "$WORK/rcpt.priv" || fail "keygen"

printf '%s' "$EXPORT_CRED" | put_secret tok-cred-export credential
rc=$(PARSER_CRED_VOLUME=tok-cred-export run_parser xogtatech/artio-custody-fileexport \
  -in /data/out.parquet -out /data/sealed.bin -endpoint "$VAULT_URL" \
  -token-column token -recipient-key /data/rcpt.pub -recipient-name analytics \
  -credential-file /run/secrets/credential)
if [ "$rc" = "0" ]; then
  pass "export sealed the rows: $(tr -d '\r' <"$WORK/.job.out" | grep -o 'rows=[0-9]*' | head -1)"
else
  fail "export parser exited $rc: $(tail -2 "$WORK/.job.out")"
fi

grep -aq '4000000000' "$WORK/sealed.bin" 2>/dev/null \
  && fail "the sealed export contains a plaintext PAN" \
  || pass "sealed export has no plaintext PAN"

if envtool -open "$WORK/sealed.bin" -priv "$WORK/rcpt.priv" >"$WORK/opened.json" 2>"$WORK/.open.err"; then
  tok7=$(tok7of "$WORK/out.parquet"); want7=$(printf '4%015d' 7)
  if python3 -c '
import sys,json
tok,want=sys.argv[1],sys.argv[2]
for l in open(sys.argv[3]):
    r=json.loads(l)
    if r["token"]==tok: sys.exit(0 if r["pan"]==want else 1)
sys.exit(2)' "$tok7" "$want7" "$WORK/opened.json"; then
    pass "recipient opened the export; row 7 recovered its original PAN"
  else
    fail "opened export did not recover row 7's PAN"
  fi
else
  fail "recipient could not open the sealed export: $(cat "$WORK/.open.err")"
fi

envtool -keygen -pub "$WORK/other.pub" -priv "$WORK/other.priv" >/dev/null
envtool -open "$WORK/sealed.bin" -priv "$WORK/other.priv" >/dev/null 2>&1 \
  && fail "a non-recipient key opened the export" \
  || pass "a non-recipient key cannot open the export (HPKE seal holds)"

# The export parser only ever held tokens and ciphertext.
grep -aq '4000000000' "$WORK/.job.out" 2>/dev/null \
  && fail "the export parser logged a PAN" \
  || pass "the export parser never saw a PAN (tokens in, ciphertext out)"

# ===========================================================================
say "3. Attacking the separated parser with malformed files"

sz=$(wc -c < "$WORK/feed.parquet")
head -c $((sz/2)) "$WORK/feed.parquet" > "$WORK/truncated.parquet"
head -c 8192 /dev/urandom      > "$WORK/random.parquet"
: > "$WORK/empty.parquet"
head -c 200 "$WORK/feed.avro"  > "$WORK/truncated.avro"

attack() { # name infile [extra args...]
  local name="$1" infile="$2"; shift 2
  local rc; rc=$(run_parser xogtatech/artio-custody-filetokenize -in "/data/$infile" -out /data/attack.out -endpoint "$TOKENIZE_URL" "$@")
  local log; log=$(cat "$WORK/.job.out")
  if [ "$rc" = "0" ]; then fail "$name: parser ACCEPTED malformed input"
  elif echo "$log" | grep -qi 'panic:'; then fail "$name: parser PANICKED"
  elif echo "$log" | grep -q '4000000000'; then fail "$name: leaked a PAN"
  else pass "$name: refused cleanly (exit $rc), no panic, no PAN"; fi
}
attack "truncated parquet" "truncated.parquet"
attack "random bytes"      "random.parquet"
attack "empty file"        "empty.parquet"
attack "truncated avro"    "truncated.avro"
attack "missing pan column" "feed.parquet" -pan-column nonesuch
attack "pan column is int"  "feed.parquet" -pan-column id

# ===========================================================================
printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
