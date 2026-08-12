#!/usr/bin/env bash
# =============================================================================
# release.sh — Build and package cloudcopy binaries for all target platforms
# =============================================================================
# Usage:
#   ./scripts/release.sh                  # build all platforms
#   ./scripts/release.sh linux-amd64      # build one platform
#   VERSION=2.1.0 ./scripts/release.sh   # override version
# =============================================================================
set -euo pipefail

VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo "2.0.0")}"
CMD="./cmd/cloudcopy"
DIST="dist"
LDFLAGS="-s -w -X main.version=${VERSION}"
BUILD="CGO_ENABLED=0 go build -ldflags=${LDFLAGS} -trimpath"

# Colour output
GREEN='\033[0;32m'; CYAN='\033[0;36m'; RESET='\033[0m'
log()  { echo -e "${CYAN}[release]${RESET} $*"; }
ok()   { echo -e "${GREEN}[release]${RESET} $*"; }

# ── Targets ───────────────────────────────────────────────────────────────────
declare -A TARGETS=(
  ["linux-amd64"]="linux/amd64"
  ["linux-arm64"]="linux/arm64"
  ["darwin-arm64"]="darwin/arm64"
  ["darwin-amd64"]="darwin/amd64"
  ["windows-amd64"]="windows/amd64"
)

build_target() {
  local name="$1"
  local platform="${TARGETS[$name]}"
  local os="${platform%/*}"
  local arch="${platform#*/}"
  local ext=""
  [[ "$os" == "windows" ]] && ext=".exe"
  local outfile="${DIST}/cloudcopy-${name}${ext}"

  log "Building ${name} (${os}/${arch})..."
  GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 go build \
    -ldflags="${LDFLAGS}" \
    -trimpath \
    -o "${outfile}" \
    "${CMD}"
  ok "  ${outfile} ($(du -sh "${outfile}" | cut -f1))"
}

# ── Run tests first ───────────────────────────────────────────────────────────
run_tests() {
  log "Running tests..."
  go test ./... -race -count=1 -timeout=120s
  ok "Tests passed"
}

# ── Generate checksums ────────────────────────────────────────────────────────
generate_checksums() {
  log "Generating SHA-256 checksums..."
  (
    cd "${DIST}"
    sha256sum cloudcopy-* > checksums.sha256 2>/dev/null || \
      shasum -a 256 cloudcopy-* > checksums.sha256
  )
  ok "Checksums → ${DIST}/checksums.sha256"
  cat "${DIST}/checksums.sha256"
}

# ── Verify static linking ─────────────────────────────────────────────────────
verify_static() {
  if command -v file &>/dev/null && [[ -f "${DIST}/cloudcopy-linux-amd64" ]]; then
    log "Verifying static linking..."
    local result
    result=$(file "${DIST}/cloudcopy-linux-amd64")
    if echo "$result" | grep -q "statically linked"; then
      ok "linux-amd64: statically linked ✓"
    else
      echo "WARNING: linux-amd64 may not be statically linked: $result"
    fi
  fi
}

# ── Create archives ───────────────────────────────────────────────────────────
create_archives() {
  log "Creating archives..."
  for name in "${!TARGETS[@]}"; do
    local os="${TARGETS[$name]%/*}"
    local ext=""
    [[ "$os" == "windows" ]] && ext=".exe"
    local binary="${DIST}/cloudcopy-${name}${ext}"
    [[ -f "$binary" ]] || continue

    if [[ "$os" == "windows" ]]; then
      if command -v zip &>/dev/null; then
        (cd "${DIST}" && zip -q "cloudcopy-${VERSION}-${name}.zip" \
          "cloudcopy-${name}${ext}" "../README.md")
        ok "  ${DIST}/cloudcopy-${VERSION}-${name}.zip"
      fi
    else
      tar -czf "${DIST}/cloudcopy-${VERSION}-${name}.tar.gz" \
        -C "${DIST}" "cloudcopy-${name}" \
        -C "$(dirname "$0")/.." README.md
      ok "  ${DIST}/cloudcopy-${VERSION}-${name}.tar.gz"
    fi
  done
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
  log "cloudcopy release build — version=${VERSION}"
  log "Go: $(go version)"

  mkdir -p "${DIST}"

  # Specific target requested?
  if [[ $# -gt 0 ]]; then
    local target="$1"
    if [[ -z "${TARGETS[$target]+x}" ]]; then
      echo "Unknown target: $target"
      echo "Valid: ${!TARGETS[*]}"
      exit 1
    fi
    build_target "$target"
    generate_checksums
    return
  fi

  # Full release
  run_tests
  for name in "${!TARGETS[@]}"; do
    build_target "$name"
  done
  verify_static
  generate_checksums
  create_archives

  log ""
  log "Release complete — version=${VERSION}"
  ls -lh "${DIST}"/cloudcopy-* | grep -v ".sha256"
}

main "$@"
