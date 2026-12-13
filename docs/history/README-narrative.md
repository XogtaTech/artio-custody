# README narrative, as it stood before 2026-12-12

> Moved from README.md on 2026-12-12. This is a historical record: it is not
> maintained and may not describe the current code. Its status and
> invariant tables contradicted each other on `k_index` rotation and some of
> their test counts were stale; the current status is in the
> [README](../../README.md).

Related records moved at the same time:
[timing floor](timing-floor-measurement.md),
[rotation rehearsal](rotation-rehearsal.md), [DR drill](dr-drill.md).

## Layout note

All five modules now carry code. `make` targets expand only to directories that
contain Go files.

## Status (as it stood)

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
| Bulk detokenize export | done — HPKE to the recipient's key, dual approval, TTL |
| Rotation dual-write | done — Phase A now runs against a live system |
| Cross-service audit correlation | done — one request id joins both trails |
| HashiCorp Vault key provider | done — KV v2, AppRole, stdlib-only |
| Containerised test environment | done — 22 checks, full rotation rehearsal |
| `k_index` rotation | done — full A1→C4 runbook, 12 tests, walked live on the CLI |
| API path (`/lookup`, `/tokenize`) | done — micro-batched, split endpoints |
| `k_index` rotation tooling | not started |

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

## Bulk detokenize export

`/v1/fetch` is a point-lookup endpoint with a per-principal row ceiling. Bulk
export is a separate path — `vaultsvc.Export` — because section 7 is direct that
this artifact is where a breach realistically happens: everything upstream holds
zero raw PAN, and then a job writes a file of live card numbers.

It seals the stream with HPKE (RFC 9180) to the **recipient's** public key. The
platform holds no matching private key, so once written it cannot read what it
produced. One KEM encapsulation covers the stream and each chunk is sealed as it
is produced, so nothing is buffered and nothing touches disk.

- Chunk indices are additional data and the stream ends with a sealed trailer, so
  a truncated or reordered artifact **fails to open** rather than yielding a
  partial file of card numbers.
- The manifest is cleartext but authenticated — a TTL reaper can read the expiry
  without any private key, and editing that expiry destroys the artifact.
- Two distinct approvers are required above a configurable row count, neither of
  them the requester. `MaxRows` is a hard ceiling approvals cannot lift.

Deliberately still a library call rather than an HTTP route: an export needs a
recipient key, approvals and a destination to stream to, none of which fit a
JSON request. Whether it becomes an operator tool or a job submission is a
deployment decision.


## The containerised test environment

Unit tests cannot check that Vault refuses the wrong key, or that the network
topology denies the wrong path. Those are properties of a deployment. So there
is one:

```sh
./deploy/testenv/up.sh        real Vault + Postgres primary/standby + 4 services
./deploy/testenv/verify.sh    22 checks
./deploy/testenv/rotate.sh    a full section 10.1 rotation rehearsal
./deploy/testenv/down.sh
```

Each service runs in its own scratch container (5.7–14.6 MB, non-root, no shell
— section 11's "no shell or package manager at runtime", literally) on four
networks. **Membership is the segmentation:**

| Container | Networks | Cannot reach |
|---|---|---|
| `tok-hmac` | secrets | anything but Vault; no listener at all |
| `tok-vaultsvc` | app, data, secrets | — |
| `tok-tokenize` | app, data | Vault — it holds no keys and needs none |
| `tok-gateway` | edge, app | Postgres and Vault, by topology |

**Vault enforces the capability split, not the code.** Each service gets its own
AppRole bound to a policy granting exactly one key path. `verify.sh` proves it
both ways round: hmacsvc reads `k_index` and is refused the DEK; vaultsvc reads
the DEK and is refused `k_index`; only the rotation tool holds both, which is
the documented section 10 exception.

**A Vault KV version is a key generation.** `k_index` v1 and v2 are two versions
of one KV path, so "fetch the current key" and "fetch the generation I am
migrating from" are the same read with a different query parameter — and Vault's
audit log records which one each service asked for.

### What it does not model

Vault runs in dev mode: in-memory, auto-unseal, known root token. That
deliberately sidesteps section 14's open decision — Shamir custodians versus
Transit auto-unseal — because the unseal ceremony is a human process a script
cannot rehearse. Everything downstream of "Vault is unsealed" is real; the
unseal is not. There is also no TLS between services.


## Invariant coverage (as it stood)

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
standby: `synchronous_standby_names` non-empty, `synchronous_commit` at `on`
or `remote_apply` (`remote_write` is refused: it waits only for the standby's
OS buffers, which a standby crash loses), and a standby genuinely in sync state. Section 9
calls for a hard gate in the assignment path rather than a dashboard alert,
because Postgres enforces durability but cannot notice that the setting has been
cleared under pressure.

The single-primary development database has no standby, so the harness calls
`AllowUnreplicated()`. That method is deliberately not a `Config` field — the
risk should be visible at the call site that accepts it, not buried in a struct
literal.


## Running the whole thing locally (closing note)

Every `-dev-*` flag exists because the corresponding production control cannot
be satisfied locally, and each one refuses to be the default. `hmacsvc` and
`vaultsvc` will not start on macOS without `-dev-allow-unprotected-memory`; the
gateway will not start without TLS unless told to; the tokenize service will not
assign without a confirmed synchronous standby unless told to.


## Observability

Every HTTP service — gateway, vaultsvc, tokenize — logs JSON to stderr with
a `request_id` on every line (and `trace_id` when tracing is on), records
request metrics by route, starts a span per request and carries the trace
to its upstreams alongside the request id the audit already carries.
`-admin-addr` (or `ADMIN_ADDR`) opens a second listener serving `/metrics`
for Prometheus and `/live` and `/ready` for an orchestrator; `/ready`
names the component that is not ready (`database`, `dek`, `vault`,
`tokenize`), and the gateway's says only that an upstream is unavailable,
not why. The API listeners gain `/live` so the gateway can probe them
without a credential.

Beyond the request metrics, the services count what section 7 sizes
everything by: `gateway_rows_total`, `tokenize_pans_total`,
`vault_access_total` by capability and outcome, `vault_rows_total`, and
`tokenize_microbatch_pending`. hmacsvc is left as it was — text logs, no
listener — on purpose: section 11 wants that process shipping nothing to
a collector that might also receive a crash report.

Tracing is off until `OTEL_EXPORTER_OTLP_ENDPOINT` is set; `LOG_FORMAT=text`
restores plain logs. The instrumentation, request ids included, is
`artio-ingest/artio-obs`, required by version (it has no dependencies beyond
the standard library); the stack it reports into is
`artio-ingest/deploy/observability`. Memory hygiene (mlockall, RLIMIT_CORE,
PR_SET_DUMPABLE) is `artio-keyring/core/hygiene`, the one copy both products use.
`deploy/testenv/up.sh` starts every service with an admin listener and
publishes the gateway's on 19464.

## Checks

```bash
ci/check.sh
```

gofmt, vet, build and `go test -race` over every module in the repository,
plus what the repository has beyond Go. It prints, on success, the list of
things it does not cover — the live databases, the cloud accounts, the
fuzzers beyond their seed corpus. A gate that quietly covers less than the
reader assumes is how a guarantee turns back into a habit.

### What CI runs

Every push and pull request (`.github/workflows/ci.yml`):

- `ci/check.sh` twice, against a PostgreSQL 17 service and against
  PostgreSQL 18, with `TOKENIZATION_TEST_DSN` set, so the store tests in
  `vaultsvc`, `rotatesvc` and `tokenizesvc/batch` run rather than skip.
- `make dr-up` and `make test-dr`: a primary and a synchronous standby
  (PostgreSQL 17) started with plain docker, and the section 9 ordering-rule
  tests in `tokenizesvc/batch/dr_test.go`, which kill the standby and the
  primary by container name.

Not run in CI: the load rig (`ARTIO_CUSTODY_LOAD`), the containerised test
environment under `deploy/testenv` (its drills, failback and rotation
rehearsal), and HashiCorp Vault, which the services reach only through
fakes in the tests.
