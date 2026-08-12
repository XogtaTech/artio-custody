# copyparq build & release
#
# Binaries are pure-Go and statically linked (CGO disabled), so cross-compiling
# is just a matter of GOOS/GOARCH — no cross toolchains needed.

BINARY  := copyparq
PKG     := ./cmd/copyparq
DIST    := dist
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOFLAGS := -trimpath

# Release matrix. PowerPC exists only on Linux and AIX in Go: modern IBM POWER
# Linux is ppc64le (little-endian), ppc64 is big-endian; AIX is a distinct OS
# (XCOFF, not ELF) so aix/ppc64 is a separate target that linux/ppc64 does NOT
# cover. AIX runs only on POWER; Windows and macOS have no PowerPC/AIX target.
PLATFORMS ?= \
	linux/amd64 linux/arm64 linux/ppc64le linux/ppc64 \
	aix/ppc64 \
	windows/amd64 windows/arm64 \
	darwin/amd64 darwin/arm64

.PHONY: build test conformance fixtures clean test-all release checksums dist-clean list-platforms help

## build: static binary for the host platform
build:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(BINARY) $(PKG)

## test: fast offline tests (no Arrow needed)
test:
	go test ./decode/... ./copybook/... ./config/... ./index/... ./encoding/... ./reader/... ./conformance/...

conformance:
	go test ./conformance/... -v

## fixtures: regenerate the fixture corpus + oracle
fixtures:
	python3 tools/gen_fixtures.py

## test-all: full test suite (needs Arrow)
test-all:
	go test ./...

# --- cross-compiled release artifacts --------------------------------------
# Every platform gets its own target, so you can build ALL or just ONE:
#   make release                # all of PLATFORMS, packaged, + SHA256SUMS
#   make dist-aix-ppc64         # just that one archive
#   make dist-linux-ppc64le     # just that one
#   make release PLATFORMS=...   # all of a custom subset
# windows -> .zip (copyparq.exe); others -> .tar.gz (copyparq). Each archive
# bundles README.md, LICENSE, NOTICE.

define gen_target
DIST_TARGETS += dist-$(1)-$(2)
dist-$(1)-$(2):
	@mkdir -p $(DIST)/$(BINARY)_$(VERSION)_$(1)_$(2)
	@echo ">> $(1)/$(2)"
	CGO_ENABLED=0 GOOS=$(1) GOARCH=$(2) go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/$(BINARY)_$(VERSION)_$(1)_$(2)/$(BINARY)$(if $(filter windows,$(1)),.exe,) $(PKG)
	@cp README.md LICENSE NOTICE $(DIST)/$(BINARY)_$(VERSION)_$(1)_$(2)/ 2>/dev/null || true
	$(if $(filter windows,$(1)),cd $(DIST) && zip -qr $(BINARY)_$(VERSION)_$(1)_$(2).zip $(BINARY)_$(VERSION)_$(1)_$(2),tar -C $(DIST) -czf $(DIST)/$(BINARY)_$(VERSION)_$(1)_$(2).tar.gz $(BINARY)_$(VERSION)_$(1)_$(2))
	@rm -rf $(DIST)/$(BINARY)_$(VERSION)_$(1)_$(2)
endef
$(foreach p,$(PLATFORMS),$(eval $(call gen_target,$(word 1,$(subst /, ,$(p))),$(word 2,$(subst /, ,$(p))))))

.PHONY: $(DIST_TARGETS)

## release: build & package ALL platforms in PLATFORMS, then checksums
release:
	@$(MAKE) --no-print-directory dist-clean
	@$(MAKE) --no-print-directory $(DIST_TARGETS)
	@$(MAKE) --no-print-directory checksums
	@echo "artifacts in $(DIST)/:" && ls -1 $(DIST)

## checksums: (re)generate SHA256SUMS over the archives in dist/
checksums:
	@cd $(DIST) && { sha256sum *.tar.gz *.zip 2>/dev/null || shasum -a 256 *.tar.gz *.zip 2>/dev/null; } > SHA256SUMS && echo "wrote $(DIST)/SHA256SUMS"

## list-platforms: show which matrix targets your local Go toolchain supports
list-platforms:
	@go tool dist list | grep -E '^(linux|windows|darwin|aix)/(amd64|arm64|ppc64|ppc64le)$$'

dist-clean:
	rm -rf $(DIST)

clean: dist-clean
	rm -f $(BINARY)
	rm -rf out

help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## //'
