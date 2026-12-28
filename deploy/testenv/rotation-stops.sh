#!/usr/bin/env bash
# A clean stop of tokenize at every step of a k_index rotation.
#
#   make dr-up test-rotation-stops
#
# On Linux the services lock their memory, so run it with `ulimit -l unlimited`.
#
# hmacsvc, vaultsvc, tokenize and rotate run on this machine against the DR
# pair. Each scenario is a whole rotation of its own database and shards with
# one stop in it: SIGTERM, as systemd sends, which compacts the delta into the
# shards on the way out. Each has a card in the delta to compact. After it,
# every card must have the token it had, by lookup (which reads the shards) and
# by tokenize, with no second row for any of them.
#
#   rotation-stops.sh [<scenario>...]    all of them by default
set -euo pipefail
cd "$(dirname "$0")/../.."

PRIMARY=${PRIMARY:-tok-pg-dr-primary}
STANDBY=${STANDBY:-tok-pg-dr-standby}
PORT=${PORT:-55543}
VS=${VS:-18681} TOK=${TOK:-18683}
PARTITIONS=8

W=$(mktemp -d)
umask 077
FAILED=0
bad() { echo "   FAIL $*"; FAILED=1; SCENARIO_BAD=1; }
die() { echo "FAIL $*" >&2; tail -n 12 "$W"/*.log >&2 || true; exit 1; }
HMAC='' VAULT='' TOKPID=''
halt() { [ -z "$1" ] || { kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; } || true; }
clean() {
  halt "$TOKPID"; halt "$HMAC"; halt "$VAULT"; TOKPID='' HMAC='' VAULT=''
  [ -z "${DB:-}" ] || docker exec "$PRIMARY" dropdb -U postgres --if-exists --force "$DB" >/dev/null 2>&1 || true
}
trap 'clean; rm -r "${W:?}"' EXIT

mkdir "$W/bin"
for p in hmacsvc/cmd/hmacsvc vaultsvc/cmd/vaultsvc tokenizesvc/cmd/tokenize rotatesvc/cmd/rotate core/cmd/shardinit core/cmd/schemagen; do
  (cd "${p%%/*}" && go build -o "$W/bin/${p##*/}" "./${p#*/}")
done
for k in k_index:1 k_index:2 dek:1; do echo "$k:$(openssl rand -hex 32)"; done > "$W/keys"
printf 'tokenize-service-store-credential-01' > "$W/credential"
echo '{"tokenize-service-store-credential-01": {"Name": "tokenize-svc", "Capabilities": ["vault:store"], "MaxRows": 1000}}' > "$W/principals.json"
KEY=(-key-file "$W/keys" -dev-allow-unprotected-memory)

up() { # up <log> <pid> <text>
  for _ in $(seq 1 150); do grep -qF "$3" "$1" 2>/dev/null && return; kill -0 "$2" 2>/dev/null || return 1; sleep 0.1; done; return 1; }
sql() { docker exec -i "$PRIMARY" psql -U postgres -d "$DB" -Atq -v ON_ERROR_STOP=1 "$@"; }
hmac() { halt "$HMAC"; : > "$W/hmac.log"; "$W/bin/hmacsvc" -socket "$W/h.sock" "${KEY[@]}" "$@" > "$W/hmac.log" 2>&1 & HMAC=$!; up "$W/hmac.log" "$HMAC" listening || die hmacsvc; }

K1=(-dual-write-table pan_index_v2 -dual-write-key-version 2) # the flags of a rotation in progress
launch() { : > "$W/tok.log"
  "$W/bin/tokenize" -addr "127.0.0.1:$TOK" -dsn-file "$W/dsn" -hmac-socket "$W/h.sock" -shard-dir "$SHARDS" -partitions "$PARTITIONS" \
    -vault-endpoint "http://127.0.0.1:$VS" -vault-credential-file "$W/credential" -allow-loopback-http -dev-allow-plaintext "$@" > "$W/tok.log" 2>&1 & TOKPID=$!; }
serve() { launch "$@"; up "$W/tok.log" "$TOKPID" "tokenize service listening" || die "tokenize $*"; }
stop() { # a clean stop, after a new card, so that there is something to compact
  [ "${1:-}" = quiet ] || card
  kill -TERM "$TOKPID"; wait "$TOKPID" || bad "tokenize exited $? on SIGTERM"; TOKPID=''; }

pans() { # pans <first> <count>
  python3 - "$1" "$2" <<'PY'
import json, sys
def luhn(b):
    return str((10 - sum((int(c) * 2 - 9 if int(c) > 4 else int(c) * 2) if i % 2 == 0 else int(c) for i, c in enumerate(reversed(b))) % 10) % 10)
print(json.dumps({"pans": [('4%014d' % i) + luhn('4%014d' % i) for i in range(int(sys.argv[1]), int(sys.argv[1]) + int(sys.argv[2]))]}))
PY
}
post() { curl -s "http://127.0.0.1:$TOK/v1/$1" -H 'content-type: application/json' -d @- | jq -c '.tokens // .'; }
card() { # one more card, remembered with its token
  local t; t=$(pans "$NEXT" 1 | post tokenize); [[ $t == \[* ]] || { bad "a new card was refused: $t"; return; }
  NEXT=$((NEXT + 1)); WANT=$(jq -c --argjson t "$t" '. + $t' <<<"$WANT"); }
rotate() { local phase=$1; shift
  "$W/bin/rotate" "$phase" -dsn-file "$W/dsn" -partitions "$PARTITIONS" "${KEY[@]}" -shard-dir "$SHARDS" -k2-version 2 "$@" > "$W/rotate.log" 2>&1; }
must() { rotate "$@" || { bad "rotate $1: $(tail -n 1 "$W/rotate.log" | cut -c1-260)"; return 1; }; }
hold() { # hold <statement>: a session that keeps a lock until release
  mkfifo "$W/fifo"; sql < "$W/fifo" >/dev/null & HOLD=$!; exec 9> "$W/fifo"; echo "BEGIN; $1;" >&9; sleep 1; }
release() { printf 'COMMIT;\n\\q\n' >&9; exec 9>&-; wait "$HOLD" || true; rm "$W/fifo"; }

all_known() { # all_known <when>
  local got want
  want=$WANT got=$(pans 0 "$NEXT" | post lookup)
  [ "$got" = "$want" ] || bad "$1: lookup answers differently for $(jq -n --argjson a "$got" --argjson b "$want" '[range($b|length)|select($a[.]!=$b[.])]|length') of $NEXT cards"
  got=$(pans 0 "$NEXT" | post tokenize)
  [ "$got" = "$want" ] || bad "$1: tokenize: $(cut -c1-120 <<<"$got")"
  [ "$(sql -c 'SELECT count(*) FROM pan_index')" = "$NEXT" ] || bad "$1: the index has $(sql -c 'SELECT count(*) FROM pan_index') rows for $NEXT cards"
}

begin() { # an installed vault, forty cards under k1, and dual-write on
  SCENARIO_BAD=0; clean; NEXT=40 WANT='[]'
  DB="rot_$(date +%s)_$RANDOM"; SHARDS=$W/shards-$DB; mkdir "$SHARDS"
  docker exec "$PRIMARY" createdb -U postgres "$DB"
  local x; for x in "" _v2; do "$W/bin/schemagen" -partitions "$PARTITIONS" -suffix "$x" | sql >/dev/null 2>&1; done
  sql -c 'DROP TABLE delta_watermark_v2'
  echo "postgres://postgres:dev@127.0.0.1:$PORT/$DB?sslmode=disable" > "$W/dsn"
  "$W/bin/shardinit" -dir "$SHARDS" -partitions "$PARTITIONS" >/dev/null
  : > "$W/vault.log"
  "$W/bin/vaultsvc" -addr "127.0.0.1:$VS" -dsn-file "$W/dsn" -principals "$W/principals.json" "${KEY[@]}" -dev-allow-plaintext > "$W/vault.log" 2>&1 & VAULT=$!
  up "$W/vault.log" "$VAULT" "listening" || die vaultsvc
  hmac -key-version 1; serve
  WANT=$(pans 0 40 | post tokenize)
  kill -9 "$TOKPID"; wait "$TOKPID" 2>/dev/null || true
  MARK=$("$W/bin/rotate" watermark -dsn-file "$W/dsn" -partitions "$PARTITIONS" 2>/dev/null)
  hmac -key-version 1 -dual-write-versions 2; serve "${K1[@]}"
  card
}
restart() { stop; serve "${K1[@]}"; all_known "restarted"; }
build() { must build -watermark "$MARK"; }
verify() { must verify -sample 30; }
swap() { must swap -sample 30 -yes; }
k2() { # the end of the rotation: k2 alone, a stop there too, and everything checked
  [ -z "$TOKPID" ] || { kill -9 "$TOKPID"; wait "$TOKPID" 2>/dev/null || true; TOKPID=''; }
  must smoke -sample 30 || true
  hmac -key-version 2; serve; all_known "under k2"
  stop; serve; all_known "under k2, restarted"
}
refused() { # refused <text> <flags>...: tokenize does not start, and says why
  local want=$1; shift; launch "$@"
  if up "$W/tok.log" "$TOKPID" "tokenize service listening"; then bad "tokenize started, and should refuse: $want"; card; all_known "started when it should not"; return; fi
  wait "$TOKPID" 2>/dev/null || true; TOKPID=''
  grep -qF "$want" "$W/tok.log" || bad "refused without saying '$want': $(tail -n 1 "$W/tok.log")"
}

no_stop() { build && verify && swap && k2; }
before_build() { restart; build && verify && swap && k2; }
during_build() { # held at its first insert into the new index
  hold 'LOCK TABLE pan_index_v2 IN SHARE ROW EXCLUSIVE MODE'
  rotate build -watermark "$MARK" & local b=$!; sleep 1.5
  # no new card: its dual write would wait for the lock as well
  stop quiet; release; wait "$b" || bad "rotate build: $(tail -n 1 "$W/rotate.log")"
  serve "${K1[@]}"; all_known "restarted"; verify && swap && k2; }
after_build() { build; restart; verify && swap && k2; }
after_verify() { build && verify; restart; swap && k2; }
during_swap() { # held after the shards moved and before the tables did
  build && verify; card
  hold 'LOCK TABLE pan_index IN ACCESS SHARE MODE'
  rotate swap -sample 30 -yes & local s=$!
  for _ in $(seq 1 50); do grep -q 'swap attempt failed' "$W/rotate.log" && break; sleep 0.2; done
  stop quiet
  launch "${K1[@]}"; sleep 2 # and started again, while the swap is half done
  release; wait "$s" || bad "rotate swap: $(tail -n 1 "$W/rotate.log")"
  sleep 1; k2; }
after_swap() { build && verify; card; swap || return 0; stop quiet; k2; }
after_swap_new_card() { # still under k1, and asked for a card it has not seen
  build && verify; swap || return 0
  local t; t=$(pans 900 1 | post tokenize); [[ $t != \[* ]] || bad "a token was issued under k1 after the swap"
  [ "$(sql -c 'SELECT count(*) FROM pan_index')" = "$NEXT" ] || bad "a row was written under k1 into the new index"
  stop quiet; k2; }
restarted_on_k1_after_swap() {
  build && verify; swap || return 0; stop quiet
  refused "pan_index_v2 does not exist" "${K1[@]}"; k2; }
after_rollback() {
  build && verify; card; swap || return 0; stop quiet
  must rollback -yes; serve "${K1[@]}"; all_known "rolled back"
  restart; verify && swap && k2; }
rolled_back_after_use() { # the new key has taken cards of its own by then
  build && verify; swap || return 0; stop quiet
  hmac -key-version 2; serve; card; card; stop
  rotate rollback -yes && bad "rolled back without the key the new cards need"
  grep -q 'k1-version' "$W/rotate.log" || bad "refused without saying what it needs"
  serve; all_known "after a refused rollback"; stop quiet
  must rollback -yes -k1-version 1 || return 0
  hmac -key-version 1 -dual-write-versions 2; serve "${K1[@]}"; all_known "rolled back"
  restart; MARK=$("$W/bin/rotate" watermark -dsn-file "$W/dsn" -partitions "$PARTITIONS" 2>/dev/null)
  build && verify && swap && k2; }
half_a_card() { # a card whose request ends between its two writes, and is then asked for again
  hold 'LOCK TABLE pan_index_v2 IN SHARE ROW EXCLUSIVE MODE'
  (pans "$NEXT" 1 | post tokenize >/dev/null 2>&1 || true) & sleep 1
  kill -9 "$TOKPID"; wait "$TOKPID" 2>/dev/null || true
  docker exec "$PRIMARY" psql -U postgres -d "$DB" -Atqc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query ILIKE '%pan_index_v2%' AND pid <> pg_backend_pid()" >/dev/null
  release; serve "${K1[@]}"; card; }
while_it_asks() { # the gate has passed, and rotate swap waits for its yes
  build && verify; mkfifo "$W/yes"
  "$W/bin/rotate" swap -dsn-file "$W/dsn" -partitions "$PARTITIONS" "${KEY[@]}" -shard-dir "$SHARDS" -k2-version 2 -sample 30 < "$W/yes" > "$W/rotate.log" 2>&1 & local s=$!
  exec 8> "$W/yes"; for _ in $(seq 1 50); do grep -q "Type 'yes'" "$W/rotate.log" && break; sleep 0.2; done
  half_a_card; echo yes >&8; exec 8>&-; rm "$W/yes"
  wait "$s" && bad "swapped, and the second index lacks a card that has a token"
  grep -q "verification gate failed" "$W/rotate.log" || bad "refused with: $(tail -n 1 "$W/rotate.log")"
  restart; MARK=$("$W/bin/rotate" watermark -dsn-file "$W/dsn" -partitions "$PARTITIONS" 2>/dev/null)
  build && verify && swap && k2; }
killed() { # killed <phase> <flags>...: with its shards moved and its tables not
  hold 'LOCK TABLE pan_index IN ACCESS SHARE MODE'
  "$W/bin/rotate" "$@" -yes -lock-timeout 30s -dsn-file "$W/dsn" -partitions "$PARTITIONS" "${KEY[@]}" -shard-dir "$SHARDS" -k2-version 2 > "$W/rotate.log" 2>&1 & local s=$!
  for _ in $(seq 1 100); do
    if [ "$1" = swap ]; then compgen -G "$SHARDS/*.v2" || break; else compgen -G "$SHARDS/*.v1" || break; fi >/dev/null; sleep 0.05; done; sleep 0.3
  kill -9 "$s"; wait "$s" 2>/dev/null || true; release; }
swap_killed() { # and run again, or given up
  build && verify; stop quiet
  killed swap -sample 30; refused "cut short" "${K1[@]}"
  rotate build -watermark "$MARK" && bad "built in the middle of a swap"
  must rollback -yes; serve "${K1[@]}"; all_known "given up"; stop
  killed swap -sample 30; swap && k2; }
rollback_killed() { # the same, with cards that the new key took
  build && verify; swap || return 0; stop quiet
  hmac -key-version 2; serve; card; card; stop quiet
  killed rollback -k1-version 1
  rotate drop-v1 -yes && bad "dropped the old generation in the middle of a rollback"
  refused "cut short"
  must swap -yes; serve; all_known "the rollback given up"; stop
  killed rollback -k1-version 1; must rollback -yes -k1-version 1 || return 0
  hmac -key-version 1 -dual-write-versions 2; serve "${K1[@]}"; all_known "rolled back"
  restart; MARK=$("$W/bin/rotate" watermark -dsn-file "$W/dsn" -partitions "$PARTITIONS" 2>/dev/null)
  build && verify && swap && k2; must drop-v1 -yes || return 0
  touch "$SHARDS/generation.moving"; stop quiet; must swap -yes; serve; all_known "a mark left after drop-v1 is cleared"
  rotate swap -yes && bad "swapped, and there is no next index"
  grep -q "no next index" "$W/rotate.log" || bad "refused with: $(tail -n 1 "$W/rotate.log")"; }
built_twice() { # an operator runs build again, after a stop or a refused swap
  build; restart; build && verify && swap && k2; }

# A primary that lost its place to its standby does not know that. It has no standby, and one commit puts it ahead of the new
# primary, so that it cannot follow it any more. So the services write nothing there that nobody asked for: left alone,
# stopped, and started again.
without_a_standby() {
  local at; card; docker stop "$STANDBY" >/dev/null
  for _ in $(seq 1 100); do [ "$(sql -c 'SELECT count(*) FROM pg_stat_replication')" = 0 ] && break; sleep 0.2; done
  sql -c 'ALTER SYSTEM SET autovacuum = off' -c 'SELECT pg_reload_conf()' >/dev/null; sleep 2; at=$(sql -c 'SELECT pg_current_wal_insert_lsn()')
  [ "$(pans 0 "$NEXT" | post lookup)" = "$WANT" ] || bad "a known card is not answered"; sleep 12
  kill -TERM "$TOKPID"; for _ in $(seq 1 150); do kill -0 "$TOKPID" 2>/dev/null || break; sleep 0.2; done
  ! kill -9 "$TOKPID" 2>/dev/null || bad "it does not stop: it waits for a standby to confirm what it wrote"; wait "$TOKPID" 2>/dev/null || true; TOKPID=''
  grep -q "not compacted, as no standby confirms" "$W/tok.log" || bad "it does not say why it did not compact: $(tail -n 1 "$W/tok.log")"
  refused "refusing to start" "${K1[@]}"; halt "$VAULT"; : > "$W/vault.log"
  "$W/bin/vaultsvc" -addr "127.0.0.1:$VS" -dsn-file "$W/dsn" -principals "$W/principals.json" "${KEY[@]}" -dev-allow-plaintext > "$W/vault.log" 2>&1 & VAULT=$!
  up "$W/vault.log" "$VAULT" "listening" || bad "vaultsvc does not start: $(tail -n 1 "$W/vault.log")"; sleep 3; halt "$VAULT"; VAULT=''
  commits() { sql -c 'SELECT pg_switch_wal()' >/dev/null; docker exec -u postgres "$PRIMARY" sh -c "pg_waldump -p \"\$PGDATA/pg_wal\" -s $at 2>/dev/null | grep 'rmgr: Transaction' | grep COMMIT" || true; }
  [ -z "$(commits)" ] || bad "something was written: $(commits)"
  sql -c 'SET synchronous_commit = local' -c "SELECT pg_logical_emit_message(true, 'test', 'x')" >/dev/null
  [ "$(commits | wc -l)" -eq 1 ] || bad "a commit is not seen: this shows nothing"
  sql -c 'ALTER SYSTEM RESET autovacuum' -c 'SELECT pg_reload_conf()' >/dev/null; docker start "$STANDBY" >/dev/null
  for _ in $(seq 1 300); do [ "$(sql -c "SELECT count(*) FROM pg_stat_replication WHERE sync_state = 'sync'")" = 1 ] && break; sleep 0.2; done
  "$W/bin/vaultsvc" -addr "127.0.0.1:$VS" -dsn-file "$W/dsn" -principals "$W/principals.json" "${KEY[@]}" -dev-allow-plaintext > "$W/vault.log" 2>&1 & VAULT=$!
  serve "${K1[@]}"; all_known "with the standby again"; stop; grep -q "compaction complete" "$W/tok.log" || bad "it does not compact any more: $(tail -n 1 "$W/tok.log")"; }

SCENARIOS=("$@")
[ $# -gt 0 ] || SCENARIOS=(no_stop before_build during_build after_build after_verify during_swap after_swap after_swap_new_card restarted_on_k1_after_swap after_rollback rolled_back_after_use while_it_asks swap_killed rollback_killed built_twice without_a_standby)
for s in "${SCENARIOS[@]}"; do
  echo "== $s"; begin; "$s" || true
  [ "$SCENARIO_BAD" = 1 ] || echo "   ok: $NEXT cards, each with its token"
done
[ "$FAILED" = 0 ] || exit 1
echo "== passed"
