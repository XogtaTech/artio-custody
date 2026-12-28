#!/bin/sh
# Each module as somebody else gets it: with GOWORK=off, so from its own go.mod and the released versions that it names, and
# not from what lies beside it here. ci/check.sh runs with the workspace, and does not notice a go.mod that names an older
# module than the code needs.
#
#   ci/standalone.sh              # what can be said before the modules are tagged
#   ci/standalone.sh --released   # for a release: every module named has to be the one here
#
# With TOKENIZATION_TEST_DSN it also has tok-schemagen, built so, make the tables of a new database, and bring one of an
# earlier release up to date.
set -eu

released=no; [ "${1:-}" != --released ] || released=yes
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
export GOWORK=off GOFLAGS=-mod=readonly
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT

own=$(go -C core list -m) && own=${own%/core}
rc=0
for m in $(find . -name go.mod -not -path '*/vendor/*' -not -path '*/.claude/*' -exec dirname {} \; | sort); do
	echo "== $m"
	if grep -n '^replace\|^	*.* => ' "$m/go.mod"; then echo "$m/go.mod has a replace, which counts for nobody else" >&2; exit 1; fi
	# Does it name the modules as they are here? Without the programs, which no other module takes. If not, the code
	# here may need one that is not tagged yet: then its tests would be of an older one.
	behind=""
	for p in $(go -C "$m" list -deps -test -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}' ./... | sort -u | grep "^$own/" || true); do
		n=${p%@*}; n=${n#"$own/"}
		d=$(go -C "$m" mod download -json "${p}" | sed -n 's/^	"Dir": "\(.*\)",*$/\1/p')
		diff -rq --exclude='*_test.go' --exclude=testenv --exclude=LICENSE --exclude='go.*' --exclude=cmd "$d" "$n" >"$w/diff" || behind="$behind ${p#"$own/"}"
	done
	to=; ! go -C "$m" list -f '{{if eq .Name "main"}}x{{end}}' ./... | grep -q x || to="-o $w/"
	# shellcheck disable=SC2086 # two words, or none
	go -C "$m" build $to ./... 2>"$w/err" || { cat "$w/err" >&2; echo "$m does not build with what its go.mod names" >&2; rc=1; continue; }
	if [ -z "$behind" ]; then
		go -C "$m" vet ./...
		go -C "$m" test ./... -count=1 -timeout=600s
	elif [ "$released" = yes ]; then
		echo "$m names$behind, which is not what is here. Tag that module first, and name it in $m/go.mod" >&2; rc=1
	else
		echo "   it builds. Its tests are for the modules here, and it names$behind: they run once those are tagged and named"
	fi
done
[ $rc = 0 ] || exit 1

echo "== tok-schemagen, by itself"
go -C core build -o "$w/tok-schemagen" ./cmd/schemagen
"$w/tok-schemagen" -partitions 64 | diff - deploy/postgres/schema.sql || { echo "deploy/postgres/schema.sql is not what tok-schemagen prints" >&2; exit 1; }
if [ -n "${TOKENIZATION_TEST_DSN:-}" ]; then
	# The program locks its memory, as it must with keys in it, and refuses to start where it may not. A runner's limit is low.
	# Where this cannot be raised, the test says so and fails.
	[ "$(uname)" != Linux ] || sudo -n prlimit --pid $$ --memlock=unlimited:unlimited 2>/dev/null || true
	GOWORK="" CUSTODY_SCHEMAGEN="$w/tok-schemagen" go -C vaultsvc test ./cmd/vaultsvc -count=1 -v -run '^TestTheProgramOnADatabaseOfEachEarlierRelease$' >"$w/out" 2>&1 || { cat "$w/out" >&2; exit 1; }
	grep -- '^ *--- PASS: TestTheProgramOnADatabaseOfEachEarlierRelease' "$w/out" || { cat "$w/out" >&2; echo "it did not run" >&2; exit 1; }
else
	echo "   TOKENIZATION_TEST_DSN names no Postgres, so it made no tables"
fi
