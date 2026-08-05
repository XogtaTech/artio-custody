# PCI Tokenization Platform

Implementation of [`tokenization-design.md`](tokenization-design.md). Read the
design first — this file says what exists in code, not what the system is.

Where the code departs from the design, it is recorded in
[`docs/deviations.md`](docs/deviations.md) rather than absorbed silently.

## Layout

Separate Go modules per service over one shared library, tied together by
`go.work`. Each service module carries a `replace` directive so it also builds
standalone, for per-service CI and container builds.

```
core/         shared library — no non-stdlib dependencies, test or otherwise
  pan/        PAN validation, constant-width packing, zeroization
  gcmsiv/     AES-GCM-SIV (RFC 8452) with a caller-supplied nonce
  keys/       key material off the Go heap, mlock'd, capability-split
  hygiene/    mlockall / RLIMIT_CORE / PR_SET_DUMPABLE, build-tagged
  index/      pan_hmac = HMAC-SHA256(k_index, PAN)[:12], partition routing
  token/      8-byte CSPRNG tokens, nonce derivation
  pg/         schema generation — partition bounds emitted from index routing
  shard/      mmap sorted shards, delta, watermark, compaction
  hmacwire/   fixed-width protocol to the HMAC service, and its client
  cmd/schemagen

hmacsvc/      holds k_index, unix socket only
  cmd/hmacsvc
tokenizesvc/  ETL and file batch path (depends on pgx)
  pgstore/    assignment, watermark, delta source, replication gate
  batch/      the section 5 pipeline
  vaultclient/ the narrow store call — store only, no fetch method exists
vaultsvc/     holds the DEK (depends on pgx)
  vaultstore/ the vault table; PRIMARY KEY (token) is the global backstop
  cmd/vaultsvc
rotatesvc/    the k_index recompute. THE ONE COMPONENT THAT HOLDS BOTH KEYS —
              deliberately, because HMAC(k2, PAN) needs the PAN and the PAN
              only exists as ciphertext. Short-lived operator tool, not a
              service. See section 10.
  cmd/rotate
  api/        section 6's /lookup and /tokenize, with micro-batching
  cmd/tokenize
gateway/      the single entry point — TLS, authn, authz, rate limits,
              fixed-floor timing padding, audit. Holds no key material.
  cmd/gateway

deploy/postgres/   schema.sql (generated)
docs/deviations.md
```

All five modules now carry code. `make` targets expand only to directories that
contain Go files.

## Status

| Area | State |
|---|---|
| PAN handling, packing, validation | done, tested |
| AES-GCM-SIV | done — full Wycheproof suite passes |
| Key custody and capability split | done, tested |
| Memory hygiene | done — verified on linux/arm64 in a container |
| pan_hmac and partition routing | done, tested |
| Token generation | done, tested |
| Database schema | done — applies and verified against Postgres 17 |
| Shard store, delta, watermark, compaction | done, tested |
| HMAC service | done — verified end to end on macOS and linux/arm64 |
| File tokenization path | done — 13 integration tests against live Postgres |
| Vault service | done — store/fetch/attributes under separate capabilities, DEK rotation, 28 tests |
| DEK rotation | done — online, resumable, mixed versions readable |
| Gateway | done — timing floor verified end to end, 25 tests |
| `k_index` rotation | done — full A1→C4 runbook, 12 tests, walked live on the CLI |
| API path (`/lookup`, `/tokenize`) | done — micro-batched, split endpoints |
| Bulk detokenize export | **not built, deliberately.** See below |
| `k_index` rotation tooling | not started |

## Getting started

```sh
make all          # fmt, vet, test with -race
make bench        # crypto throughput
make build-ucs    # linux/amd64, CGO disabled — section 15's thin slice
make cgo-audit    # fails if anything pulls in CGO
```

Memory hygiene does not exist on macOS. The syscalls are only exercised in a
container:

```sh
make test-linux     # full suite on linux/arm64
make test-hygiene   # with and without CAP_IPC_LOCK — must fail closed without
```

Database:

```sh
make db-up            # single primary on :55533
make db-schema        # generate and apply the schema
make db-verify        # SQL-level invariant checks
make test-integration # the batch pipeline against live Postgres
make db-down
```

Ports are configurable: `make db-up PGPORT=55999`.

### DR topology

Section 9's ordering rule only means something against a real synchronous
standby, so there is a second topology for it — built with plain `docker`, no
Compose required:

```sh
make dr-up        # primary + standby, synchronous, on :55543 and :55544
make dr-schema
make test-dr      # the ordering-rule tests, including killing the primary
make dr-status
make dr-down
```

`make test-dr` passes the container names to the tests, which is how they are
able to `docker kill` the primary mid-batch and `docker stop` the standby. Those
two tests skip without them, so a plain `go test` never tries to kill anything.

## Notes for anyone picking this up

**`core` has zero dependencies.** Not "few" — zero, including test
dependencies. The Wycheproof vectors are vendored into `core/gcmsiv/testdata`
rather than imported, and the Linux syscalls go through the standard `syscall`
package rather than `golang.org/x/sys`. Keep it that way if you can; it is the
cheapest supply-chain control this codebase has.

**The schema is generated, not written.** Partition bounds come from
`index.PartitionLowerBound`, the same function the tokenize service uses to
route a `pan_hmac` to a shard. Edit `core/pg/schema.go` and regenerate; do not
edit `deploy/postgres/schema.sql`. If the two ever disagree, every worker writes
across partition boundaries and the sort that creates locality stops working.

**`UNIQUE (pan_hmac)` must stay exactly one column.** Adding anything to it
makes `ON CONFLICT (pan_hmac)` fail to match any constraint at runtime, which
breaks the concurrent assignment path in section 5. There is a test for this
because it has already happened once.

**Parallelism is configuration, never a constant.** Section 15 requires that
14 → 128 threads be a config change rather than a refactor.

**The vault service refuses dangerous configurations at startup**, not at
request time. A principal holding both `vault:store` and `vault:fetch` defeats
section 4's split, and one holding fetch without CDE attestation is a scope leak
under section 13. `NewStaticAuthorizer` rejects both.

## Why there is no bulk detokenize export

`/v1/fetch` is a point-lookup endpoint with a per-principal row ceiling. It is
not the bulk export path, and it should not grow into one.

Section 7 is direct that this is where a breach realistically happens:
everything upstream holds zero raw PAN, and then a job writes a file of live
card numbers. The controls the design asks for — envelope encryption **to the
recipient's key** so the platform cannot read what it just produced, streaming
to destination rather than staging on local disk, a hard TTL with verified
deletion, and dual approval above a row threshold — none of them fit in a JSON
response body.

Building that as a separate, deliberately awkward path is the right shape. The
row ceiling on each principal is what keeps `/v1/fetch` honest in the meantime.

## Invariant coverage

All seven invariants in the design's appendix are covered.

| Invariant | Where |
|---|---|
| Same PAN always yields the same token | `TestSamePANSameToken`, `TestCompactionPreservesResolution` — across restarts and compactions. Rotations are not covered; rotation is not built |
| No token is ever assigned to two PANs | `TestNoTokenAssignedTwice` — the vault's `PRIMARY KEY (token)` |
| No PAN ever receives two tokens | `TestIntraBatchDeduplication` (dedupe) and `TestConcurrentBatchesConverge` (`ON CONFLICT`) |
| Delta reconstructs exactly after an unclean restart | `shard.TestDeltaSurvivesUncleanRestart` and `TestDeltaReconstructsFromPostgres`; `TestWatermarkOnlyMovesForward` |
| No output emitted before its mapping is confirmed on DR | `TestEmittedTokensExistOnDR`, `TestNoTokensEmittedWhileStandbyIsDown`, and `TestPrimaryDeathNeverStrandsAnEmittedToken` — the last one `docker kill`s the primary mid-run and verifies every emitted token is on DR. `make dr-up && make test-dr` |
| Token-not-found alerts fire | `vaultsvc.TestTokenNotFoundIsAnError`, `TestFetchNotFoundIsNot200`, `TestNotFoundReportIsBounded` |
| Rotation preserves every mapping | `rotatesvc.TestRotationPreservesEveryMapping` and `TestUniqueViolationHaltsTheBuild`. Also walked end to end on the CLI: 300 cards through the live stack, full A1→B5 runbook, then the services restarted under k2 alone — 300/300 tokens identical |

## A note on the replication gate

`pgstore.Store` refuses to assign unless a commit would actually wait for a
standby: `synchronous_standby_names` non-empty, `synchronous_commit` at
`remote_write` or stronger, and a standby genuinely in sync state. Section 9
calls for a hard gate in the assignment path rather than a dashboard alert,
because Postgres enforces durability but cannot notice that the setting has been
cleared under pressure.

The single-primary development database has no standby, so the harness calls
`AllowUnreplicated()`. That method is deliberately not a `Config` field — the
risk should be visible at the call site that accepts it, not buried in a struct
literal.

## Running the whole thing locally

Four processes plus Postgres. The order matters — each depends on the one above.

```sh
make db-up && make db-schema
go run ./core/cmd/shardinit -dir ./var/shards -partitions 64

# 1. holds k_index, unix socket only
go run ./hmacsvc/cmd/hmacsvc -socket ./var/hmac.sock -key-file ./var/keys.txt \
    -dev-allow-unprotected-memory

# 2. holds the DEK
VAULT_DSN=... go run ./vaultsvc/cmd/vaultsvc -addr 127.0.0.1:8443 \
    -key-file ./var/keys.txt -principals ./var/vault-principals.json \
    -dev-allow-unprotected-memory

# 3. holds the lookup structure, no keys
TOKENIZE_DSN=... VAULT_CREDENTIAL=... go run ./tokenizesvc/cmd/tokenize \
    -addr 127.0.0.1:8081 -hmac-socket ./var/hmac.sock -shard-dir ./var/shards \
    -dev-allow-unreplicated

# 4. the entry point, no keys
go run ./gateway/cmd/gateway -addr 127.0.0.1:8080 \
    -principals ./var/gw-principals.json -upstream-credentials ./var/gw-upstream.json \
    -tokenize-floor 100ms -dev-allow-plaintext
```

Every `-dev-*` flag exists because the corresponding production control cannot
be satisfied locally, and each one refuses to be the default. `hmacsvc` and
`vaultsvc` will not start on macOS without `-dev-allow-unprotected-memory`; the
gateway will not start without TLS unless told to; the tokenize service will not
assign without a confirmed synchronous standby unless told to.

### The timing floor, measured

The control from residual risk 3, on the running system:

```
/tokenize  known card       0.1017 s
/tokenize  new card         0.1020 s
/tokenize  new card         0.1023 s
/lookup    known card       0.0013 s   (deliberately not padded)
```

A known and a new PAN differ by half a millisecond against a 100 ms floor. The
unpadded `/lookup` at 1.3 ms shows the ~78x gap the padding exists to hide —
which is why section 6 splits the endpoints rather than padding both.

## Rotating k_index

Section 10.1's runbook, one subcommand per step. Phase A runs online with the
system live; only Phase B needs the window.

```sh
export ROTATE_DSN=...
W=$(rotate watermark -partitions 64)                       # A1
rotate build   -watermark $W -k2-version 2 -shard-dir ...  # A3-A5, online
rotate verify  -k2-version 2 -sample 1000                  # B3, the gate
rotate swap    -k2-version 2 -shard-dir ...                # B4
rotate smoke   -k2-version 2                               # B5
# soak, then:
rotate drop-v1 -k2-version 2                               # C4
```

`swap` re-runs the verification gate immediately before acting, promotes the
shard pointer first (an atomic swap of which files are mmap'd, no database
lock), and rolls the pointer back automatically if the rename cannot get its
lock. `rollback` reverses a completed swap for a failed smoke test.

**This is the one component that holds both `k_index` and the DEK.** Section 10
is explicit that the recompute needs them simultaneously — "exactly the
combination the capability split in section 4 exists to prevent". It is a
separate module and a separate short-lived binary so that the exception is
visible in the dependency graph rather than hidden in a service. Run it on the
crypto node, and do not leave it running.

Two details that only show up in production and are handled here:

- **The identity sequence.** The v2 table is loaded with explicit `token_id`s,
  so its sequence is still at 1. Left alone, the first assignment after the swap
  collides with an existing row and keeps colliding. The fixup is inside the
  swap transaction.
- **The rename lock.** `ACCESS EXCLUSIVE` queues ahead of new readers, so one
  long-running query stacks everything behind it. The swap retries with a short
  `lock_timeout` rather than waiting, and aborts after five minutes.
