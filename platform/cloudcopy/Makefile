# =============================================================================
#  cloudcopy — xogtatech.com open source
#  https://github.com/xogtatech/cloudcopy
# =============================================================================

PKG     := github.com/xogtatech/cloudcopy
CMD     := ./cmd/cloudcopy
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "2.0.0")
LDFLAGS := -s -w -X main.version=$(VERSION)
BUILD   := CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -trimpath
DIST    := dist

.PHONY: all clean test coverage lint vuln vet staticcheck sbom tidy \
        linux-amd64 linux-arm64 darwin-arm64 darwin-amd64 windows-amd64 \
        verify-static release

# ── Default: build all targets ────────────────────────────────────────────────
all: linux-amd64 linux-arm64 darwin-arm64 darwin-amd64 windows-amd64
	@echo ""
	@echo "cloudcopy $(VERSION) — xogtatech.com"
	@ls -lh $(DIST)/cloudcopy-* 2>/dev/null || ls -lh $(DIST)/

# ── Platform targets ──────────────────────────────────────────────────────────
linux-amd64:
	@mkdir -p $(DIST)
	GOOS=linux   GOARCH=amd64  $(BUILD) -o $(DIST)/cloudcopy-linux-amd64    $(CMD)
	@echo "✓  linux/amd64    (ELF statically linked — EDLR edge nodes, x86 servers)"

linux-arm64:
	@mkdir -p $(DIST)
	GOOS=linux   GOARCH=arm64  $(BUILD) -o $(DIST)/cloudcopy-linux-arm64    $(CMD)
	@echo "✓  linux/arm64    (ELF statically linked — AKS Graviton, ARM servers)"

darwin-arm64:
	@mkdir -p $(DIST)
	GOOS=darwin  GOARCH=arm64  $(BUILD) -o $(DIST)/cloudcopy-darwin-arm64   $(CMD)
	@echo "✓  darwin/arm64   (Mach-O — M1/M2/M3/M4 Mac)"

darwin-amd64:
	@mkdir -p $(DIST)
	GOOS=darwin  GOARCH=amd64  $(BUILD) -o $(DIST)/cloudcopy-darwin-amd64   $(CMD)
	@echo "✓  darwin/amd64   (Mach-O — Intel Mac)"

windows-amd64:
	@mkdir -p $(DIST)
	GOOS=windows GOARCH=amd64  $(BUILD) -o $(DIST)/cloudcopy-windows-amd64.exe $(CMD)

.PHONY: dist-aix-ppc64
dist-aix-ppc64:
	GOOS=aix     GOARCH=ppc64  $(BUILD) -o $(DIST)/cloudcopy-aix-ppc64     $(CMD)
	@echo "✓  windows/amd64  (PE)"

# ── Verify ELF static linking ─────────────────────────────────────────────────
verify-static: linux-amd64
	@echo "Verifying static linking..."
	@file $(DIST)/cloudcopy-linux-amd64 | grep -q "statically linked" && \
		echo "✓ statically linked" || echo "✗ NOT statically linked"
	@ldd $(DIST)/cloudcopy-linux-amd64 2>&1 | grep -q "not a dynamic executable" && \
		echo "✓ no dynamic deps" || echo "check ldd output above"

# ── Tests ─────────────────────────────────────────────────────────────────────
test:
	go test ./... -v -race -count=1 -timeout=120s

coverage:
	go test ./... -coverprofile=coverage.out -covermode=atomic -timeout=120s
	go tool cover -func=coverage.out | grep -E "total|cloudcopy"
	go tool cover -html=coverage.out -o coverage.html
	@echo "HTML report → coverage.html"

# ── Code quality ──────────────────────────────────────────────────────────────
vet:
	go vet ./...

lint:
	@which golangci-lint > /dev/null 2>&1 || \
		go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
	golangci-lint run ./...

staticcheck:
	@which staticcheck > /dev/null 2>&1 || \
		go install honnef.co/go/tools/cmd/staticcheck@latest
	staticcheck ./...

vuln:
	@which govulncheck > /dev/null 2>&1 || \
		go install golang.org/x/vuln/cmd/govulncheck@latest
	govulncheck ./...

# ── SBOM ─────────────────────────────────────────────────────────────────────
sbom:
	@which cyclonedx-gomod > /dev/null 2>&1 || \
		go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@latest
	cyclonedx-gomod app -output sbom.xml -main cmd/cloudcopy
	@echo "SBOM → sbom.xml"

# ── Maintenance ───────────────────────────────────────────────────────────────
tidy:
	go mod tidy
	go mod verify

clean:
	rm -rf $(DIST) coverage.out coverage.html sbom.xml

# ── Full CI pipeline ──────────────────────────────────────────────────────────
ci: tidy vet test coverage lint vuln all verify-static sbom
	@echo ""
	@echo "CI passed ✓  cloudcopy $(VERSION) — xogtatech.com"

# ── Release ───────────────────────────────────────────────────────────────────
release: ci
	@chmod +x scripts/release.sh
	VERSION=$(VERSION) ./scripts/release.sh
