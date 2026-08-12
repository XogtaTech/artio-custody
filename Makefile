# Development targets. See README.md for what is built and docs/deviations.md
# for where the code departs from the design.

GO          ?= go
PARTITIONS  ?= 64
PG          ?= tok-pg-primary
# 55432/55433 are commonly taken by other local Postgres containers; override
# with `make db-up PGPORT=...` if these collide too.
PGPORT      ?= 55533
PGPORT_STANDBY ?= 55534

# The workspace root is not itself a module, so `./...` does not resolve there.
# Services are separate modules (one per service, sharing core), and the ones
# not yet implemented have a go.mod but no packages — which `go build` treats as
# an error. Expand to only those module directories that actually contain Go
# files, so the build works as services land one at a time.
MODULES := core hmacsvc vaultsvc tokenizesvc rotatesvc gateway
PKGS     = $(shell for d in $(MODULES); do \
	if [ -n "$$(find $$d -name '*.go' -print -quit 2>/dev/null)" ]; then echo ./$$d/...; fi; \
done)

# The ingestion platform (OSS core) lives under platform/ as five more modules.
# They are built separately from the vault rather than folded into PKGS: they
# are a different product on a different licence, and keeping the two lists
# apart is what makes "build the OSS tier" a thing you can actually do.
PLATFORM_MODULES := copyparq pullparq cloudcopy pushparq parq

# Section 15: run containers as linux/arm64 natively rather than emulated
# amd64. ARM's weaker memory model makes it a stricter test for 128-way
# concurrency than x86.
DEV_PLATFORM ?= linux/arm64
GOIMAGE      ?= golang:1.26-alpine

# --cap-add IPC_LOCK and --ulimit memlock=-1 are what let mlockall succeed;
# without them core/hygiene correctly fails closed.
DOCKER_GO = docker run --rm --platform $(DEV_PLATFORM) \
	--cap-add IPC_LOCK --ulimit memlock=-1 \
	-v "$(CURDIR)":/src -w /src $(GOIMAGE)

.PHONY: all
all: fmt vet test

.PHONY: fmt
fmt:
	gofmt -w $(MODULES)

.PHONY: vet
vet:
	$(GO) vet $(PKGS)

.PHONY: test
test:
	$(GO) test $(PKGS) -race

# --- the ingestion platform (OSS core) ------------------------------------

.PHONY: platform-build
platform-build:
	@for m in $(PLATFORM_MODULES); do \
		echo "==> platform/$$m"; \
		(cd platform/$$m && $(GO) build ./...) || exit 1; \
	done

# Runs every module before failing, rather than stopping at the first. One
# module (cloudcopy) arrived with failing tests; aborting there would hide the
# state of the four that pass. See platform/README.md.
.PHONY: platform-test
platform-test:
	@rc=0; for m in $(PLATFORM_MODULES); do \
		echo "==> platform/$$m"; \
		(cd platform/$$m && $(GO) test ./...) || rc=1; \
	done; exit $$rc

# The open-core split in design/secure-ingestion-design.md §8.1 rests on the
# vault being a separate process behind a network API — "a licence boundary that
# requires no code forking and no linking entanglement". That holds only while
# nothing imports across the line, and an import is one careless line away.
#
# Co-locating both tiers in one repository makes that line easier to cross by
# accident, so it is checked rather than remembered. A violation is not a style
# problem: it would mean the OSS binaries cannot be distributed without the paid
# vault source.
.PHONY: licence-boundary
licence-boundary:
	@bad=$$(grep -rln 'pci\.internal/tokenization/' platform --include='*.go' 2>/dev/null); \
	if [ -n "$$bad" ]; then \
		echo "LICENCE BOUNDARY VIOLATION — OSS platform code imports the paid vault:"; \
		echo "$$bad" | sed 's/^/    /'; \
		echo ""; \
		echo "The vault is reached over its network API, never by import. See §8.1."; \
		exit 1; \
	fi; \
	echo "licence boundary intact — no platform module imports a vault module"

# Integration tests need a live Postgres. They skip without the DSN, so plain
# `make test` stays runnable with no database.
.PHONY: test-integration
test-integration:
	@docker exec $(PG) pg_isready -U postgres -q 2>/dev/null || { \
		echo "Postgres is not running. Try: make db-up"; exit 1; }
	TOKENIZATION_TEST_DSN='postgres://postgres:dev@localhost:$(PGPORT)/tokenization' \
		$(GO) test $(PKGS) -race -count=1

# Fault injection lives behind a build tag, so a production binary has no
# injection points at all — not disabled ones. These tests only compile with it.
.PHONY: test-faults
test-faults:
	@docker exec $(PG) pg_isready -U postgres -q 2>/dev/null || { \
		echo "Postgres is not running. Try: make db-up"; exit 1; }
	TOKENIZATION_TEST_DSN='postgres://postgres:dev@localhost:$(PGPORT)/tokenization' \
		$(GO) test -tags faultinject $(PKGS) -run 'Crash|Partial|Repeated|Injection' -count=1 -v

# Prove the production build carries none of it.
.PHONY: verify-no-faults
verify-no-faults:
	@CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -o /tmp/tok-prod-check ./tokenizesvc/cmd/tokenize
	@if strings /tmp/tok-prod-check | grep -q 'batch.after-vault-store'; then \
		echo "FAIL: fault point names are present in a production binary"; exit 1; \
	else echo "no fault point names in the production binary"; fi
	@rm -f /tmp/tok-prod-check

.PHONY: bench
bench:
	$(GO) test ./core/... -run XXX -bench . -benchmem

# --- cross-platform -------------------------------------------------------
#
# Section 15: do not defer first contact with UCS to the end of development.
# `make build-ucs` is the thin slice — it proves the linux/amd64 build and the
# CGO audit on every commit rather than at the end.

.PHONY: build-ucs
build-ucs:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build $(PKGS)
	@echo "linux/amd64 build OK, CGO disabled"

.PHONY: cgo-audit
cgo-audit:
	@if $(GO) list -f '{{.ImportPath}} {{.CgoFiles}}' $(PKGS) | grep -v '\[\]$$'; then \
		echo "CGO dependency found — see section 15"; exit 1; \
	else echo "no CGO dependencies"; fi

# The memory hygiene syscalls do not exist on macOS. This is the only place
# they are actually exercised.
.PHONY: test-linux
test-linux:
	$(DOCKER_GO) sh -c 'apk add --no-cache gcc musl-dev >/dev/null && $(GO) test $(PKGS) -race'

.PHONY: test-hygiene
test-hygiene:
	@echo "--- with IPC_LOCK: all three protections must apply ---"
	@$(DOCKER_GO) sh -c '$(GO) test ./core/hygiene/ ./core/keys/ -v -run "TestApply|TestLocked"'
	@echo "--- without IPC_LOCK: mlockall must fail, and say how to fix it ---"
	@docker run --rm --platform $(DEV_PLATFORM) --ulimit memlock=65536 \
		-v "$(CURDIR)":/src -w /src $(GOIMAGE) \
		sh -c '$(GO) test ./core/hygiene/ -v -run TestApply'

# --- database -------------------------------------------------------------

.PHONY: schema
schema:
	@mkdir -p deploy/postgres
	$(GO) run ./core/cmd/schemagen -partitions $(PARTITIONS) > deploy/postgres/schema.sql
	@echo "wrote deploy/postgres/schema.sql with $(PARTITIONS) partitions"

# A single primary, started with plain docker so it works without Compose.
# Enough for schema work and the invariant checks. It cannot exercise the
# ordering rule in section 9 — that needs the DR topology below.
.PHONY: db-up
db-up:
	@docker rm -f $(PG) >/dev/null 2>&1 || true
	docker run -d --name $(PG) \
		-e POSTGRES_PASSWORD=dev -e POSTGRES_DB=tokenization \
		-p $(PGPORT):5432 postgres:17-alpine >/dev/null
	@printf "waiting for postgres"; \
	for i in $$(seq 1 60); do \
		if docker exec $(PG) pg_isready -U postgres -q 2>/dev/null; then \
			echo " ready on localhost:$(PGPORT)"; exit 0; fi; \
		printf "."; sleep 1; \
	done; echo " timed out"; exit 1

# --- DR topology ------------------------------------------------------------
#
# Primary plus a genuinely synchronous standby, built with plain docker — no
# Compose required. This is the topology section 9's ordering rule needs, and
# the only one in which the appendix's "kill the primary mid-batch and verify"
# means anything.
#
#   make dr-up      bring up primary + standby, synchronous
#   make test-dr    run the ordering-rule tests against it
#   make dr-status  show replication state
#   make dr-down    tear down

DR_NET      := tok-dr
DR_PRIMARY  := tok-pg-dr-primary
DR_STANDBY  := tok-pg-dr-standby
DR_VOLUME   := tok-dr-standby
DR_PORT     ?= 55543
DR_PORT_STANDBY ?= 55544

.PHONY: dr-up
dr-up: dr-down
	@docker network create $(DR_NET) >/dev/null
	@# The primary starts WITHOUT synchronous_standby_names. With it set and no
	@# standby connected, every commit blocks — including the ones pg_basebackup
	@# needs to make.
	@docker run -d --name $(DR_PRIMARY) --network $(DR_NET) \
		-e POSTGRES_PASSWORD=dev -e POSTGRES_DB=tokenization -p $(DR_PORT):5432 \
		postgres:17-alpine \
		-c wal_level=replica -c max_wal_senders=8 -c hot_standby=on \
		-c synchronous_commit=remote_apply >/dev/null
	@printf "waiting for primary"; \
	for i in $$(seq 1 60); do \
		docker exec $(DR_PRIMARY) pg_isready -U postgres -q 2>/dev/null && break; \
		printf "."; sleep 1; done; echo " ready"
	@# The official image's pg_hba has no replication entry.
	@docker exec $(DR_PRIMARY) sh -c \
		"echo 'host replication all all scram-sha-256' >> /var/lib/postgresql/data/pg_hba.conf"
	@docker exec $(DR_PRIMARY) psql -U postgres -q -c "SELECT pg_reload_conf();" >/dev/null
	@docker run --rm --network $(DR_NET) -e PGPASSWORD=dev -v $(DR_VOLUME):/data \
		postgres:17-alpine sh -c 'rm -rf /data/* && \
		pg_basebackup -h $(DR_PRIMARY) -U postgres -D /data -Fp -Xs -R -S standby1 -C >/dev/null && \
		echo "primary_conninfo = '"'"'host=$(DR_PRIMARY) user=postgres password=dev application_name=standby1'"'"'" \
			>> /data/postgresql.auto.conf'
	@# The basebackup ran as root; the standby runs as postgres.
	@docker run --rm -v $(DR_VOLUME):/d postgres:17-alpine \
		sh -c 'chown -R postgres:postgres /d && chmod 0700 /d'
	@docker run -d --name $(DR_STANDBY) --network $(DR_NET) --user postgres \
		-v $(DR_VOLUME):/var/lib/postgresql/data -p $(DR_PORT_STANDBY):5432 \
		postgres:17-alpine postgres -c hot_standby=on >/dev/null
	@printf "waiting for standby"; \
	for i in $$(seq 1 60); do \
		docker exec $(DR_STANDBY) pg_isready -U postgres -q 2>/dev/null && break; \
		printf "."; sleep 1; done; echo " ready"
	@# Only now is it safe to demand a synchronous standby.
	@docker exec $(DR_PRIMARY) psql -U postgres -q \
		-c "ALTER SYSTEM SET synchronous_standby_names = 'standby1';" \
		-c "SELECT pg_reload_conf();" >/dev/null
	@sleep 2
	@$(MAKE) --no-print-directory dr-status
	@echo "primary on :$(DR_PORT), synchronous standby on :$(DR_PORT_STANDBY)"

.PHONY: dr-status
dr-status:
	@docker exec $(DR_PRIMARY) psql -U postgres -t -c \
		"SELECT application_name || ' ' || state || ' ' || sync_state FROM pg_stat_replication;" \
		| sed 's/^/  replication: /'
	@docker exec $(DR_PRIMARY) psql -U postgres -t -c "SHOW synchronous_commit;" \
		| sed 's/^/  synchronous_commit: /' | head -1

.PHONY: dr-schema
dr-schema:
	@$(GO) run ./core/cmd/schemagen -partitions $(PARTITIONS) | \
		docker exec -i $(DR_PRIMARY) psql -U postgres -d tokenization -q -v ON_ERROR_STOP=1
	@echo "schema applied to the DR primary"

# The container names let the tests kill the standby and the primary, which is
# the only way to test what the design says happens when they die.
.PHONY: test-dr
test-dr:
	@docker exec $(DR_PRIMARY) pg_isready -U postgres -q 2>/dev/null || { \
		echo "DR topology is not running. Try: make dr-up"; exit 1; }
	TOKENIZATION_DR_PRIMARY_DSN='postgres://postgres:dev@localhost:$(DR_PORT)/tokenization' \
	TOKENIZATION_DR_STANDBY_DSN='postgres://postgres:dev@localhost:$(DR_PORT_STANDBY)/tokenization' \
	TOKENIZATION_DR_PRIMARY_CONTAINER='$(DR_PRIMARY)' \
	TOKENIZATION_DR_STANDBY_CONTAINER='$(DR_STANDBY)' \
		$(GO) test ./tokenizesvc/batch/ -run 'DR|Emitted|Standby|Primary' -v -count=1 -timeout 10m

.PHONY: dr-down
dr-down:
	@docker rm -f $(DR_PRIMARY) $(DR_STANDBY) >/dev/null 2>&1 || true
	@docker network rm $(DR_NET) >/dev/null 2>&1 || true
	@docker volume rm $(DR_VOLUME) >/dev/null 2>&1 || true

.PHONY: db-schema
db-schema: schema
	docker exec -i $(PG) psql -U postgres -d tokenization -q -v ON_ERROR_STOP=1 \
		< deploy/postgres/schema.sql
	@echo "schema applied"

.PHONY: db-verify
db-verify:
	docker exec -i $(PG) psql -U postgres -d tokenization \
		< core/pg/testdata/invariants.sql

.PHONY: db-reset
db-reset:
	docker exec $(PG) psql -U postgres -q \
		-c "DROP DATABASE IF EXISTS tokenization WITH (FORCE);" \
		-c "CREATE DATABASE tokenization;"
	@$(MAKE) db-schema

.PHONY: db-down
db-down:
	@docker rm -f $(PG) >/dev/null 2>&1 || true
	@echo "database stopped"

.PHONY: clean
clean:
	rm -rf bin/
	$(GO) clean -testcache
