#!/usr/bin/env bash
# Everything, in order, end to end.
#
# The suites are not independent: several are destructive, and one leaves the
# environment failed over on purpose. So the environment is rebuilt between
# them, and the order runs from cheapest to most destructive:
#
#   verify    properties of a fresh deployment
#   matrix    54 permutation cells
#   races     concurrency, multi-process
#   filepath  parquet/avro tokenize + export end to end, and parser attacks
#   failures  each dependency removed in turn (ends by wiping dev-mode Vault)
#   rotate    the section 10.1 runbook
#   rotate-dek  the DEK re-encrypt, online, and the old DEK retired
#   drdrill   failover to site B
#   failback  and back to site A
#
# The Go suites run first, since a failure there makes the rest meaningless.

set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

TOTAL_OK=0; TOTAL_BAD=0
declare -a SUMMARY=()
banner() { printf '\n\033[1m########## %s\033[0m\n' "$*"; }
record() { # record <name> <exit> <detail>
  if [ "$2" -eq 0 ]; then TOTAL_OK=$((TOTAL_OK+1)); SUMMARY+=("  PASS  $1 — $3")
  else TOTAL_BAD=$((TOTAL_BAD+1)); SUMMARY+=("  FAIL  $1 — $3"); fi
}
tally() { sed 's/\x1b\[[0-9;]*m//g' "$1" | grep -oE '[0-9]+ (passed|cells: [0-9]+ passed)[^\n]*' | tail -1; }

DSN='postgres://postgres:dev@localhost:55533/tokenization'

banner "Go suites (unit + integration, -race)"
if TOKENIZATION_TEST_DSN="$DSN" go test ./core/... ./hmacsvc/... ./vaultsvc/... \
     ./tokenizesvc/... ./rotatesvc/... ./gateway/... -race -count=1 >/tmp/all-go.log 2>&1; then
  record "go -race" 0 "$(grep -c '^ok' /tmp/all-go.log) packages"
else
  record "go -race" 1 "$(grep -E '^(FAIL|---)' /tmp/all-go.log | head -3 | tr '\n' ' ')"
fi

banner "fault injection (build-tagged)"
if TOKENIZATION_TEST_DSN="$DSN" go test -tags faultinject ./tokenizesvc/batch/ \
     -run 'Crash|Partial|Repeated|Injection' -count=1 >/tmp/all-fault.log 2>&1; then
  record "fault injection" 0 "all crash-boundary tests"
else
  record "fault injection" 1 "$(grep -E '^(---|FAIL)' /tmp/all-fault.log | head -2 | tr '\n' ' ')"
fi
make verify-no-faults >/tmp/all-nofault.log 2>&1
record "production binary is fault-free" $? "$(tail -1 /tmp/all-nofault.log)"

for stage in verify matrix races filepath; do
  banner "$stage"
  ./deploy/testenv/up.sh >/tmp/all-up.log 2>&1 || { record "$stage" 1 "environment failed to build"; continue; }
  ./deploy/testenv/$stage.sh >/tmp/all-$stage.log 2>&1
  record "$stage" $? "$(tally /tmp/all-$stage.log)"
done

banner "dependency failures"
./deploy/testenv/up.sh >/tmp/all-up.log 2>&1
./deploy/testenv/failures.sh >/tmp/all-failures.log 2>&1
record "dependency failures" $? "$(tally /tmp/all-failures.log)"

banner "rotation runbook"
./deploy/testenv/up.sh >/tmp/all-up.log 2>&1
./deploy/testenv/rotate.sh >/tmp/all-rotate.log 2>&1
if sed 's/\x1b\[[0-9;]*m//g' /tmp/all-rotate.log | grep -q 'every mapping preserved'; then
  record "rotation" 0 "$(sed 's/\x1b\[[0-9;]*m//g' /tmp/all-rotate.log | grep -E 'tokens identical' | tail -1 | xargs)"
else
  record "rotation" 1 "$(sed 's/\x1b\[[0-9;]*m//g' /tmp/all-rotate.log | tail -2 | tr '\n' ' ')"
fi

banner "DEK rotation"
./deploy/testenv/up.sh >/tmp/all-up.log 2>&1
./deploy/testenv/rotate-dek.sh >/tmp/all-rotate-dek.log 2>&1
if sed 's/\x1b\[[0-9;]*m//g' /tmp/all-rotate-dek.log | grep -q 'every card preserved'; then
  record "DEK rotation" 0 "$(sed 's/\x1b\[[0-9;]*m//g' /tmp/all-rotate-dek.log | grep -E 'with v[0-9]+ unloaded' | tail -1 | xargs)"
else
  record "DEK rotation" 1 "$(sed 's/\x1b\[[0-9;]*m//g' /tmp/all-rotate-dek.log | tail -2 | tr '\n' ' ')"
fi

banner "failover, then failback"
./deploy/testenv/up.sh >/tmp/all-up.log 2>&1
./deploy/testenv/drdrill.sh >/tmp/all-dr.log 2>&1
record "failover to site B" $? "$(tally /tmp/all-dr.log)"
./deploy/testenv/failback.sh >/tmp/all-fb.log 2>&1
record "failback to site A" $? "$(tally /tmp/all-fb.log)"

banner "RESULT"
printf '%s\n' "${SUMMARY[@]}"
printf '\n\033[1m%d suites passed, %d failed\033[0m\n' "$TOTAL_OK" "$TOTAL_BAD"
[ "$TOTAL_BAD" -eq 0 ]
