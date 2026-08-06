#!/usr/bin/env bash
# End-to-end and adversarial tests for the file paths (design section 5 and 7).
#
# These run the real binaries as one-shot containers against the live
# environment: file tokenization through the tokenize image (which holds no key
# and parses the file), and bulk export through the vaultsvc image (which holds
# the DEK and seals the output). Then it attacks the parser with malformed files,
# because section 4 names the parser as the system's productive memory-safety
# attack surface.
#
# Requires the environment from up.sh, with replication healthy.

set -uo pipefail
cd "$(dirname "$0")/../.."
. .testenv/approle.env

G="http://127.0.0.1:${GATEWAY_PORT}"
P="${PARTITIONS:-8}"
PGP="${PG_PASS:-dev}"
TOKENIZE_STORE_CRED='tokenize-service-store-credential-01'

# A work dir under $HOME so Docker Desktop can bind-mount it.
WORK="$(mktemp -d "${HOME}/.tok-filepath.XXXXXX")"
trap 'rm -rf "$WORK"; docker rm -f tok-filejob tok-exportjob >/dev/null 2>&1' EXIT
chmod 0777 "$WORK"

PASS=0; FAIL=0
say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
pass() { PASS=$((PASS+1)); printf '   \033[32mPASS\033[0m %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); printf '   \033[31mFAIL\033[0m %s\n' "$*"; }

feedgen() { ( cd fileio && GOWORK=off go run ./cmd/feedgen "$@" ); }
envtool() { ( cd core   && GOWORK=off go run ./cmd/envtool "$@" ); }

# Run the tokenize image once, in file mode, wired exactly like tok-tokenize:
# app+data networks, the hmac socket and shard volumes, no secrets access.
# Prints the container's exit code; leaves logs retrievable until the next call.
run_tokenize_file() {
  local infile="$1" outfile="$2"; shift 2
  docker rm -f tok-filejob >/dev/null 2>&1
  docker create --name tok-filejob --network tok-app \
    -v tok-run:/run/tok -v tok-shards:/var/lib/tokenization/shards \
    -v "$WORK":/data \
    -e VAULT_CREDENTIAL="$TOKENIZE_STORE_CRED" \
    tok/tokenize \
    -file-in "/data/$infile" -file-out "/data/$outfile" \
    -dsn "postgres://postgres:$PGP@tok-pg:5432/tokenization" \
    -hmac-socket /run/tok/hmac.sock \
    -shard-dir /var/lib/tokenization/shards \
    -partitions "$P" \
    -vault-endpoint http://tok-vaultsvc:8443 "$@" >/dev/null
  docker network connect tok-data tok-filejob
  docker start -a tok-filejob >"$WORK/.job.out" 2>&1
  echo $?
}

# ===========================================================================
say "1. File tokenization end to end (design section 5)"

for fmt in parquet avro; do
  feedgen -out "$WORK/feed.$fmt" -rows 50 || { fail "$fmt: feedgen"; continue; }
  rc=$(run_tokenize_file "feed.$fmt" "out.$fmt")
  if [ "$rc" != "0" ]; then
    fail "$fmt: tokenize job exited $rc: $(tail -1 "$WORK/.job.out")"
    continue
  fi
  pass "$fmt: tokenized 50 rows through the real engine (replication gate on)"

  # Every output token is a 16-hex string and none is a PAN.
  bad=$(feedgen -verify "$WORK/out.$fmt" -column token \
        | python3 -c '
import sys,json
bad=0
for line in sys.stdin:
    t=json.loads(line)["token"]
    if len(t)!=16 or not all(c in "0123456789abcdef" for c in t) or t.startswith("4000000000"):
        bad+=1
print(bad)')
  [ "$bad" = "0" ] && pass "$fmt: all 50 tokens are 16-hex, none looks like a PAN" \
                    || fail "$fmt: $bad tokens malformed or PAN-shaped"

  # The output must not carry a pan column at all.
  if feedgen -verify "$WORK/out.$fmt" -column pan 2>/dev/null | grep -q '4000000000'; then
    fail "$fmt: output still exposes the PAN column"
  else
    pass "$fmt: output has no pan column"
  fi

  # Prove the tokens are REAL: detokenize row 7's token through the gateway and
  # check it returns exactly the PAN feedgen put in row 7.
  tok7=$(feedgen -verify "$WORK/out.$fmt" -column token \
         | python3 -c 'import sys,json
for l in sys.stdin:
    r=json.loads(l)
    if str(r["id"])=="7": print(r["token"])')
  want7=$(printf '4%015d' 7)
  got=$(curl -s -X POST "$G/v1/detokenize" \
        -H 'Authorization: Bearer settlement-credential-00000000001' \
        -H 'Content-Type: application/json' -d "{\"tokens\":[\"$tok7\"]}")
  if echo "$got" | grep -q "$want7"; then
    pass "$fmt: row 7 token detokenizes to its original PAN — the mapping is real"
  else
    fail "$fmt: row 7 token did not resolve to $want7: $got"
  fi

  # Idempotency: tokenizing the same feed again yields identical tokens.
  run_tokenize_file "feed.$fmt" "out2.$fmt" >/dev/null
  a=$(feedgen -verify "$WORK/out.$fmt"  -column token)
  b=$(feedgen -verify "$WORK/out2.$fmt" -column token)
  [ "$a" = "$b" ] && pass "$fmt: re-running gives identical tokens (idempotent)" \
                   || fail "$fmt: tokens changed on re-run"
done

# ===========================================================================
say "2. Bulk export end to end (design section 7)"

# A recipient keypair. The platform will hold only the public half.
envtool -keygen -pub "$WORK/rcpt.pub" -priv "$WORK/rcpt.priv" || fail "keygen"

# Export the tokens from the parquet we just produced, sealed to the recipient.
docker rm -f tok-exportjob >/dev/null 2>&1
docker create --name tok-exportjob --network tok-app \
  -v tok-conf:/etc/tok:ro -v "$WORK":/data \
  --cap-add IPC_LOCK --ulimit memlock=-1 \
  tok/vaultsvc \
  -export-in /data/out.parquet -export-out /data/sealed.bin \
  -token-column token \
  -recipient-key /data/rcpt.pub -recipient-name analytics-team \
  -export-principal batch-exporter -approvals alice,bob \
  -dsn "postgres://postgres:$PGP@tok-pg:5432/tokenization" \
  -vault-addr http://tok-vault:8200 \
  -vault-role-id "$VAULT_RID" -vault-secret-id "$VAULT_SID" >/dev/null
docker network connect tok-data tok-exportjob
docker network connect tok-secrets tok-exportjob
docker start -a tok-exportjob >"$WORK/.export.out" 2>&1
xrc=$?
if [ "$xrc" = "0" ]; then
  pass "export sealed 50 rows to the recipient key: $(grep -o 'rows=[0-9]*' "$WORK/.export.out" | head -1)"
else
  fail "export job exited $xrc: $(tail -2 "$WORK/.export.out")"
fi

# The sealed file must NOT contain any PAN in the clear.
if grep -aq '4000000000' "$WORK/sealed.bin" 2>/dev/null; then
  fail "the sealed export contains a plaintext PAN"
else
  pass "sealed export has no plaintext PAN (envelope-encrypted)"
fi

# Only the recipient's private key can open it, and what comes out is the PANs.
if envtool -open "$WORK/sealed.bin" -priv "$WORK/rcpt.priv" >"$WORK/opened.json" 2>"$WORK/.open.err"; then
  # Row 7's token must map back to PANForID(7).
  want7=$(printf '4%015d' 7)
  tok7=$(feedgen -verify "$WORK/out.parquet" -column token \
         | python3 -c 'import sys,json
for l in sys.stdin:
    r=json.loads(l)
    if str(r["id"])=="7": print(r["token"])')
  if python3 -c '
import sys,json
tok,want=sys.argv[1],sys.argv[2]
for l in open(sys.argv[3]):
    r=json.loads(l)
    if r["token"]==tok:
        sys.exit(0 if r["pan"]==want else 1)
sys.exit(2)' "$tok7" "$want7" "$WORK/opened.json"; then
    pass "recipient opened the export; row 7 recovered its original PAN"
  else
    fail "opened export did not recover row 7's PAN"
  fi
else
  fail "recipient could not open the sealed export: $(cat "$WORK/.open.err")"
fi

# A DIFFERENT key must not open it.
envtool -keygen -pub "$WORK/other.pub" -priv "$WORK/other.priv" >/dev/null
if envtool -open "$WORK/sealed.bin" -priv "$WORK/other.priv" >/dev/null 2>&1; then
  fail "a non-recipient key opened the sealed export"
else
  pass "a non-recipient key cannot open the export (HPKE seal holds)"
fi

# ===========================================================================
say "3. Attacking the parser with malformed files (design section 4)"
#
# The parser runs in the tokenize process, which holds no key. Each malformed
# input must fail cleanly: non-zero exit, no panic, no PAN in the logs, and no
# hang. A valid feed exists at feed.parquet; derive corrupt variants from it.

sz=$(wc -c < "$WORK/feed.parquet")
head -c $((sz/2)) "$WORK/feed.parquet" > "$WORK/truncated.parquet"
head -c 8192 /dev/urandom > "$WORK/random.parquet"
: > "$WORK/empty.parquet"
cp "$WORK/feed.avro" "$WORK/truncated.avro"; truncate -s $(( $(wc -c < "$WORK/feed.avro") / 3 )) "$WORK/truncated.avro" 2>/dev/null || head -c 200 "$WORK/feed.avro" > "$WORK/truncated.avro"

attack() { # name infile [extra tokenize args...]
  local name="$1" infile="$2"; shift 2
  local rc; rc=$(run_tokenize_file "$infile" "attack.out" "$@")
  local log; log=$(cat "$WORK/.job.out")
  if [ "$rc" = "0" ]; then
    fail "$name: parser ACCEPTED malformed input (exit 0)"
  elif echo "$log" | grep -qi 'panic:'; then
    fail "$name: parser PANICKED: $(echo "$log" | grep -i panic | head -1)"
  elif echo "$log" | grep -q '4000000000'; then
    fail "$name: error output leaked a PAN"
  else
    pass "$name: refused cleanly (exit $rc), no panic, no PAN"
  fi
}

attack "truncated parquet"      "truncated.parquet"
attack "random bytes"           "random.parquet"
attack "empty file"             "empty.parquet"
attack "truncated avro"         "truncated.avro"
# A well-formed file whose PAN column is missing or the wrong type.
attack "missing pan column"     "feed.parquet" -pan-column nonesuch
attack "pan column is an int"   "feed.parquet" -pan-column id

# The parser process must have no route to a key: it is not on the secrets net.
if docker inspect -f '{{json .NetworkSettings.Networks}}' tok-filejob 2>/dev/null | grep -q tok-secrets; then
  fail "the file job is on the secrets network — the parser can reach Vault"
else
  pass "the parser process is off the secrets network — a parser bug is not a key"
fi

# ===========================================================================
printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
