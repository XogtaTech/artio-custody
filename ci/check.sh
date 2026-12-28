#!/bin/sh
# Everything the tokenization platform claims, checked in one command.
#
# The claims are the ones a PCI assessor would ask about: that a token cannot
# be reversed without the vault, that format-preserving encryption preserves
# the format, that a card number never reaches a log. Ungated until now,
# across seven modules.
#
#   ci/check.sh
#
# What it does not cover is printed at the end. That list is the point as much
# as the checks are: a gate that quietly covers less than the reader assumes is
# how a guarantee turns back into a habit.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

# Every module in the repository, found rather than listed, so a module added
# without being named here is still gated. Vendored trees and leftover
# worktrees are not ours to check.
modules=$(find . -name go.mod \
	-not -path '*/vendor/*' -not -path '*/third_party/*' \
	-not -path '*/node_modules/*' -not -path '*/.claude/*' \
	-exec dirname {} \; | sort)

for m in $modules; do
	echo "== $m"
	(
		cd "$m"
		unformatted=$(gofmt -l . | grep -vE 'vendor/|third_party/' || true)
		if [ -n "$unformatted" ]; then
			echo "gofmt would rewrite:" >&2
			echo "$unformatted" >&2
			exit 1
		fi
		go vet ./...
		# Into a temporary directory when there is anything to write: `go build
		# ./...` puts a binary beside every main package, and some of those
		# binaries are committed, so the gate left the working tree dirty every
		# time it ran. A module with no main package writes nothing and takes
		# the plain form, because -o wants somewhere to put something.
		if go list -f '{{if eq .Name "main"}}x{{end}}' ./... | grep -q x; then
			go build -o "$(mktemp -d)/" ./...
		else
			go build ./...
		fi
		go test ./... -race -count=1 -timeout=900s
	)
done

echo "== each module by itself, with GOWORK=off"
sh ci/standalone.sh

echo "== shared proxy rule vectors"
# core/netproxy/testdata/proxy-conformance.json is a copy of artio-ingest's
# docs/proxy-conformance.json, the test vectors of the estate's one outbound
# proxy rule (artio-ingest docs/PROXY.md), which core/netproxy is tested
# against. The copy must equal artio-ingest's, so the implementations cannot
# drift apart. An unreachable or missing upstream file fails the check: it is
# never a pass.
vectors_ref=${ARTIO_INGEST_PROXY_VECTORS_REF:-main}
upstream=$(mktemp)
if ! curl -fsSL --retry 3 --retry-delay 5 -o "$upstream" \
	"https://raw.githubusercontent.com/XogtaTech/artio-ingest/$vectors_ref/docs/proxy-conformance.json"; then
	echo "could not read artio-ingest's docs/proxy-conformance.json at $vectors_ref; the shared proxy vectors were not checked" >&2
	exit 1
fi
diff -u "$upstream" core/netproxy/testdata/proxy-conformance.json || {
	echo "core/netproxy/testdata/proxy-conformance.json differs from artio-ingest's docs/proxy-conformance.json at $vectors_ref; copy it and make core/netproxy pass it" >&2
	exit 1
}
rm -f "$upstream"

cat <<'GAPS'

== passed. what this gate does not cover:

  - Postgres and Vault. The services' stores are exercised against fakes
    unless the environment names real ones.
  - A KMS. make test-kms runs the services with their keys in a real Vault
    Transit, and CI runs that; make test-ranger, with a real Ranger KMS, is run
    by its own workflow. Nothing runs against AWS.
  - The gateway end to end. Each service is tested on its own; the path a
    card actually takes through all of them is a deployment, not a test.
  - Anything an assessor would call evidence. Green here is not an audit.
GAPS
