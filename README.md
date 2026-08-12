# snook-custody — PCI tokenization vault

**snook-custody** is the paid tier of the open-core split. It is the vault: PANs in,
irreversible tokens out, keys never leaving the premises.

Implementation of [`tokenization-design.md`](tokenization-design.md) — read the
design first, since this file says what exists in code, not what the system is.

> **On the name** (settled 2026-08-12). This product previously had none: it was
> "tokenization", "the vault", or `tokenizesvc` depending on who was writing, none
> of which goes on an invoice. *Custody* is the word the design already leans on —
> §4.2 has descoping "leaning on custody" — and it deliberately avoids anything
> containing "Vault", which would collide permanently with HashiCorp Vault, the
> product this one stores its keys in. It is a descriptive term and therefore a
> weak mark alone, which is why it carries the `snook-` prefix: it inherits
> Snook's distinctiveness, matches the five ingestion tools, and reads as the paid
> member of that family rather than an unrelated product. Screening is outstanding.
>
> **Module paths stay `pci.internal/tokenization/...`.** They are never published
> and "tokenization" names the domain accurately. Renaming seven paths nobody
> outside will ever see would be churn without benefit.

Where the code departs from the design, it is recorded in
[`docs/deviations.md`](docs/deviations.md) rather than absorbed silently.

## Sibling repositories

This is the **paid tier** of an open-core split, and it is a standalone
repository for that reason.

| Repository | Contents | Tier |
|---|---|---|
| **this one** | **snook-custody** — the vault. CDE cryptography. | Paid, private |
| `xogtatech-platform` | **Snook** — snook-decode, snook-extract, snook-ship, snook-load, snook-run. Emits OpenLineage **column lineage** naming which columns this vault masked. | **OSS core**, publishable |
| `Snook` | Design documents and the API contracts both tiers implement | Private |

`secure-ingestion-design.md` §8.1 makes the split architectural: the vault is a
separate process behind a network API, "a licence boundary that requires no code
forking and no linking entanglement". Keeping the repositories separate is what
makes publishing the OSS tier **additive** — what is there is what ships — rather
than subtractive, where you publish by excluding this repository and a single
forgotten exclusion leaks CDE cryptography permanently.

**Nothing in the OSS tier may import this repository.** The interface is the HTTP
API in `Snook/api/vault-http-api.md`, which is versioned in neither
implementation so that neither owns it.

To work across the boundary, check the repositories out side by side and add
their modules to `go.work` locally — `go.work` spans directories, not
repositories, so coordinated builds and tests do not require coordinated history.
Do not commit those `use` lines.

## Guides

- [`docs/implementation-guide.md`](docs/implementation-guide.md) — deploying and
  operating the platform: components, segmentation, keys, runbooks, testing.
- [`docs/user-guide.md`](docs/user-guide.md) — for application teams: the API,
  the file paths, error handling, and staying out of PCI scope.
- [`docs/security-audit.md`](docs/security-audit.md) — internal security audit.
- [`docs/pentest.md`](docs/pentest.md) — internal penetration test.
- [`docs/deviations.md`](docs/deviations.md) — every deviation and finding.

## Layout

Separate Go modules per service over one shared library, tied together by
`go.work`. Each service module carries a `replace` directive so it also builds
standalone, for per-service CI and container builds.

```
core/         shared library — no non-stdlib dependencies, test or otherwise
  pan/        PAN validation, constant-width packing, zeroization
  panaead/    AES-GCM behind pan_ct — FIPS-approved, from the validated Go module
  gcmsiv/     AES-GCM-SIV (RFC 8452) — retained for migration reads only
  fpe/        FF1 format-preserving encryption (NIST SP 800-38G) for pii-class
              columns. Reversible with the key — never a substitute for a vault
              token. Tweak scoping, Luhn preservation, power-on self-test.
  keys/       key material off the Go heap, mlock'd, capability-split
  hygiene/    mlockall / RLIMIT_CORE / PR_SET_DUMPABLE, build-tagged
  index/      pan_hmac = HMAC-SHA256(k_index, PAN)[:12], partition routing
  token/      8-byte CSPRNG tokens, nonce derivation
  pg/         schema generation — partition bounds emitted from index routing
  shard/      mmap sorted shards, delta, watermark, compaction
  hmacwire/   fixed-width protocol to the HMAC service, and its client
  envelope/   HPKE streaming encryption to a recipient's key, for bulk export
  reqid/      request correlation across service boundaries
  keys/vault  HashiCorp Vault KV v2 + AppRole, over stdlib http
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
fileio/       parquet/avro parser — pure Go, its own module, imports no key.
              The separated file parser (deviations §22): holds nothing.
  cmd/filetokenize  parser client -> tokenize /v1/batch/tokenize
  cmd/fileexport    parser client -> vaultsvc /v1/export (sealed)
  cmd/feedgen       test-feed generator

deploy/postgres/   schema.sql (generated)
docs/              implementation-guide, user-guide, security-audit,
                   pentest, deviations
```

All five modules now carry code. `make` targets expand only to directories that
contain Go files.

## Status

| Area | State |
|---|---|
| PAN handling, packing, validation | done, tested |
| AES-GCM (pan_ct) | done — stdlib GCM, validated module under GOFIPS140 |
| FF1 FPE (pii columns) | done — passes NIST SP 800-38G vectors, AES-128/192/256; wants independent crypto review |
| AES-GCM-SIV | retained for migration reads only; Wycheproof suite passes |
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

### The DR drill

```sh
./deploy/testenv/up.sh && ./deploy/testenv/drdrill.sh
```

Two complete sites. Site B runs warm against the read-only standby — serving
detokenization but refusing to assign — then site A is stopped entirely, every
process and not just Postgres, and site B takes over.

Vault's own DR is out of scope: that is the Vault team's, and their contract is
that a DR-site service's endpoint resolves to the right keys. What this tests is
ours — that our processes at the DR site fetch their own keys, serve reads
throughout, and can **tokenize a NEW PAN and detokenize a token issued on the
lost site**.

Two things it surfaces, both in `docs/deviations.md` §17: the DR tokenize tier
needs a restart at promotion to rebuild its delta, and the promoted node has no
standby so the replication gate blocks writes until one exists.

### Everything, end to end

```sh
./deploy/testenv/runall.sh
```

Runs the Go suites, fault injection, then each container suite with a rebuild
between the destructive ones, finishing with failover to site B and failback to
site A. `failback.sh` uses `pg_rewind`, which needs `wal_log_hints` to have been
on before the failover — see `docs/deviations.md` §18, which is a cluster-build
decision rather than a DR-procedure one.

### The rotation rehearsal

`rotate.sh` runs section 10.1 end to end against the live stack. The
verification gate is the interesting line:

```
v1 pan_index:    count=150 sum=11325 distinct_tokens=150
v2 pan_index_v2: count=150 sum=11325 distinct_tokens=150
```

100 of those rows were rebuilt by the crypto pass from the vault. The other 50
were assigned *while the pass was running* and exist in v2 only because
dual-write caught them — which is exactly what step A2 is for. After the swap
the stack restarts under k2 alone and all 100 seeded cards resolve to their
original tokens.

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
# A2: dual-write, so Phase A runs against a live system
#   hmacsvc  -dual-write-versions 2
#   tokenize -dual-write-table pan_index_v2 -dual-write-key-version 2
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
