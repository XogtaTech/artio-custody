#!/usr/bin/env bash
# =============================================================================
# bootstrap.sh — First-time setup on a machine with Go 1.22+
# =============================================================================
# Run this once after cloning. It downloads dependencies, generates go.sum,
# verifies everything compiles, and runs the full test suite.
#
# Usage:
#   chmod +x scripts/bootstrap.sh
#   ./scripts/bootstrap.sh
# =============================================================================
set -euo pipefail

GREEN='\033[0;32m'; CYAN='\033[0;36m'; RED='\033[0;31m'; RESET='\033[0m'
log()  { echo -e "${CYAN}[bootstrap]${RESET} $*"; }
ok()   { echo -e "${GREEN}[bootstrap]${RESET} $*"; }
err()  { echo -e "${RED}[bootstrap]${RESET} $*" >&2; exit 1; }

# ── Prerequisites ──────────────────────────────────────────────────────────────
log "Checking prerequisites..."

command -v go &>/dev/null || err "Go not found. Install from https://go.dev/dl/"

GO_VERSION=$(go version | awk '{print $3}' | sed 's/go//')
REQUIRED="1.22"
if ! awk "BEGIN{exit !($GO_VERSION >= $REQUIRED)}"; then
    err "Go $REQUIRED+ required, found $GO_VERSION"
fi
ok "Go $GO_VERSION ✓"

# ── Dependencies ───────────────────────────────────────────────────────────────
log "Downloading dependencies..."
go mod download
go mod verify
ok "Dependencies verified ✓"

# ── Build check ────────────────────────────────────────────────────────────────
log "Verifying build..."
CGO_ENABLED=0 go build ./...
ok "Build successful ✓"

# ── Tests ──────────────────────────────────────────────────────────────────────
log "Running tests..."
go test ./... -race -count=1 -timeout=120s
ok "All tests passed ✓"

# ── Coverage ───────────────────────────────────────────────────────────────────
log "Generating coverage report..."
go test ./... -coverprofile=coverage.out -covermode=atomic -timeout=120s
COVERAGE=$(go tool cover -func=coverage.out | grep '^total' | awk '{print $3}')
ok "Coverage: $COVERAGE ✓"

# ── Optional tools ─────────────────────────────────────────────────────────────
log "Installing optional tools..."

if ! command -v golangci-lint &>/dev/null; then
    log "  Installing golangci-lint..."
    go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
fi

if ! command -v govulncheck &>/dev/null; then
    log "  Installing govulncheck..."
    go install golang.org/x/vuln/cmd/govulncheck@latest
fi

if ! command -v staticcheck &>/dev/null; then
    log "  Installing staticcheck..."
    go install honnef.co/go/tools/cmd/staticcheck@latest
fi

# ── Quick native build ─────────────────────────────────────────────────────────
log "Building native binary..."
mkdir -p dist
CGO_ENABLED=0 go build \
    -ldflags="-s -w" \
    -trimpath \
    -o dist/adls-copy \
    ./cmd/adls-copy

BINARY_SIZE=$(du -sh dist/adls-copy | cut -f1)
ok "Binary: dist/adls-copy ($BINARY_SIZE) ✓"

# ── Summary ────────────────────────────────────────────────────────────────────
echo ""
ok "Bootstrap complete."
echo ""
echo "  Run all platforms:     make all"
echo "  Run tests:             make test"
echo "  Run with coverage:     make coverage"
echo "  Lint:                  make lint"
echo "  Vulnerability scan:    make vuln"
echo "  Full CI check:         make ci"
echo ""
echo "  Quick test run:"
echo "    ./dist/cloudcopy --help"
