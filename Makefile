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
MODULES := core keycustody hmacsvc vaultsvc tokenizesvc rotatesvc gateway
PKGS     = $(shell for d in $(MODULES); do \
	if [ -n "$$(find $$d -name '*.go' -print -quit 2>/dev/null)" ]; then echo ./$$d/...; fi; \
done)

# Section 15: run containers as linux/arm64 natively rather than emulated
# amd64. ARM's weaker memory model makes it a stricter test for 128-way
# concurrency than x86.
DEV_PLATFORM ?= linux/arm64
GOIMAGE      ?= golang:1.26-alpine

# --cap-add IPC_LOCK and --ulimit memlock=-1 are what let mlockall succeed;
# without them hygiene (artio-keyring/core/hygiene) correctly fails closed.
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
	@$(DOCKER_GO) sh -c '$(GO) test github.com/xogtatech/artio-keyring/core/hygiene ./core/keys/ -v -run "TestApply|TestLocked"'
	@echo "--- without IPC_LOCK: mlockall must fail, and say how to fix it ---"
	@docker run --rm --platform $(DEV_PLATFORM) --ulimit memlock=65536 \
		-v "$(CURDIR)":/src -w /src $(GOIMAGE) \
		sh -c '$(GO) test github.com/xogtatech/artio-keyring/core/hygiene -v -run TestApply'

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
	@docker rm -fv $(PG) >/dev/null 2>&1 || true
	docker run -d --name $(PG) \
		-e POSTGRES_PASSWORD=dev -e POSTGRES_DB=tokenization \
		-p $(PGPORT):5432 postgres:17-alpine >/dev/null
	@# -h: over TCP. The image's entrypoint first runs a temporary server on the
	@# socket alone to initialise, then restarts it; asked on the socket,
	@# pg_isready says ready inside that window and the next command fails.
	@printf "waiting for postgres"; \
	for i in $$(seq 1 60); do \
		if docker exec $(PG) pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null; then \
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
	@# Over TCP, as in db-up: the socket also answers during initialisation.
	@printf "waiting for primary"; \
	for i in $$(seq 1 60); do \
		docker exec $(DR_PRIMARY) pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null && break; \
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

# The keys in a KMS, against that pair, whose standby it promotes at the end: a
# real Vault Transit, or a real Ranger KMS (3 GB of memory, a 650 MB download;
# RANGER_DIR=<dir> uses one that is up).
#
# Before it, on the same database: the programs with simulated KMSs, in random orders of
# moves, rotations, kills and older copies (keycustody/cmd/tok-keys/model_test.go), and a
# move between two real Vaults.
KEYS_TEST = TOKENIZATION_TEST_PROGRAMS=1 TOKENIZATION_DR_STANDBY_CONTAINER='$(DR_STANDBY)' TOKENIZATION_TEST_DSN='postgres://postgres:dev@localhost:$(DR_PORT)/tokenization?sslmode=disable' \
	$(GO) test ./keycustody/cmd/tok-keys -count=1 -v
.PHONY: test-kms test-ranger test-kms-switch
test-kms:
	$(KEYS_TEST) -timeout 20m -run 'TestModel|TestAChange|TestNothingGoes'
	@$(MAKE) --no-print-directory test-kms-switch
	@$(MAKE) --no-print-directory test-kms-switch FROM=gcp-kms TO=azure-keyvault
	@deploy/testenv/kms.sh
test-ranger:
	@KMS=ranger-kms deploy/testenv/kms.sh

# A vault moved between two real KMSs and back, every card read back at each step. FROM and
# TO are vault or ranger-kms (4 GB of memory, a 650 MB download), or a cloud's name for one
# simulated on this machine: no cloud is asked.
FROM ?= vault
TO   ?= vault
test-kms-switch:
	@cd keycustody && $(GO) mod download
	TOKENIZATION_KMS_FROM=$(FROM) TOKENIZATION_KMS_TO=$(TO) \
	TOKENIZATION_KMS_TESTENV="$$(cd keycustody && $(GO) list -m -f '{{.Dir}}' github.com/xogtatech/artio-keyring/kms)/testenv" \
		$(KEYS_TEST) -timeout 15m -run TestLiveSwitch

# A clean stop of tokenize at each step of a k_index rotation, and hmacsvc started again
# under a running tokenize.
.PHONY: test-rotation-stops
test-rotation-stops:
	TOKENIZATION_TEST_PROGRAMS=1 TOKENIZATION_TEST_DSN='postgres://postgres:dev@localhost:$(DR_PORT)/tokenization?sslmode=disable' \
		$(GO) test ./tokenizesvc/cmd/tokenize -count=1
	PRIMARY='$(DR_PRIMARY)' PORT='$(DR_PORT)' deploy/testenv/rotation-stops.sh

# The primary's host brought back from an older image, in three states, each on a new pair.
.PHONY: test-older-image
test-older-image:
	@for state in ahead past equal; do \
		$(MAKE) --no-print-directory dr-down dr-up >/dev/null && \
		TOKENIZATION_DR_PRIMARY_DSN='postgres://postgres:dev@localhost:$(DR_PORT)/tokenization' \
		TOKENIZATION_DR_STANDBY_DSN='postgres://postgres:dev@localhost:$(DR_PORT_STANDBY)/tokenization' \
		TOKENIZATION_DR_PRIMARY_CONTAINER='$(DR_PRIMARY)' \
		TOKENIZATION_DR_STANDBY_CONTAINER='$(DR_STANDBY)' \
			$(GO) test ./tokenizesvc/batch/ -run "TestAnOlderImageAssignsNothing/$$state" -v -count=1 -timeout 5m || exit 1; \
	done

.PHONY: dr-down
dr-down:
	@docker rm -fv $(DR_PRIMARY) $(DR_STANDBY) >/dev/null 2>&1 || true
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
	@docker rm -fv $(PG) >/dev/null 2>&1 || true
	@echo "database stopped"

.PHONY: clean
clean:
	rm -rf bin/
	$(GO) clean -testcache
