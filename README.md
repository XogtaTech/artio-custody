# Artio Custody

PCI tokenization built for the bulk load, not only the card swipe.

Artio Custody replaces primary account numbers (PANs) with stable 64-bit
tokens and keeps the PANs in a vault, so every system that holds only tokens
(the lake, the warehouse, the reports) stays out of PCI DSS scope. Tokens are
random, so nothing outside the vault can reverse them, and stable, so tables
still join on them.

It answers at the scale a migration needs
([artio-ingest/docs/measurements/estate-2026](https://github.com/xogtatech/artio-ingest/tree/main/docs/measurements/estate-2026)):

- **96.6 million rows** tokenized through an installed Custody in one session
  on leased servers, September 2026.
- **2.4 million lookups a second** from one Custody at peak.
- **3.75 million protected rows a second** across six source servers against
  one Custody pair, November 2026.

Card numbers leave in bulk only as an export sealed to the recipient's
post-quantum key (HPKE with ML-KEM-768 and X25519), under dual approval and
with an expiry. Custody cannot open its own exports.

Engines read card numbers back under a grant, not a credential. artio-etl, a
Spark job or a notebook proves who it is with a short-lived workload identity
token and declares a purpose and a column; the gateway answers only when a
grant covers them, within its ceilings and lifetime, and audits every request
without the values
([artio-ingest ADR 0004](https://github.com/xogtatech/artio-ingest/blob/main/docs/adr/0004-the-reverse-path.md)).

**Pilots, commercial licences and questions:** contact@xogtatech.com.

The design is [`tokenization-design.md`](tokenization-design.md); this file
records what exists in code, and [`docs/deviations.md`](docs/deviations.md)
records where the code departs from the design.

## Status

The current release is v1.6.5 ([CHANGELOG.md](CHANGELOG.md)).

| Area | State |
|---|---|
| PAN validation, packing, zeroisation (`core/pan`) | done, tested |
| AES-GCM-SIV (`core/gcmsiv`) | done — the vendored Wycheproof suite passes |
| Key custody and capability split (`core/keys`) | done, tested |
| Memory hygiene (mlockall, `RLIMIT_CORE`, `PR_SET_DUMPABLE`) | done — exercised only on Linux; see [What it does not do](#what-it-does-not-do) |
| `pan_hmac` and partition routing (`core/index`) | done, tested |
| Token generation (`core/token`) | done, tested |
| Database schema | generated from `core/pg`; CI applies it against PostgreSQL 17 and 18 |
| Shard store, delta, watermark, compaction (`core/shard`) | done, tested |
| HMAC service (`hmacsvc`) | done — holds `k_index`, Unix socket only |
| Tokenize service (`tokenizesvc`) | done — `/lookup` and `/tokenize` (micro-batched, split endpoints) and `/v1/batch/tokenize` |
| File paths, parquet and avro (`fileio`) | done — a separate parser process that holds no key ([deviations §21–22](docs/deviations.md)) |
| Vault service (`vaultsvc`) | done — store, fetch, attributes and export under separate capabilities; 36 tests |
| Bulk detokenize export | done — `POST /v1/export` on vaultsvc, used by `fileexport`; HPKE-sealed to the recipient's key, dual approval by approval records each approver makes with their own credential (`POST /v1/export/approvals`), TTL. Verified deletion is not done ([deviations §9](docs/deviations.md)) |
| DEK rotation | done — `vaultsvc -rotate-dek` re-encrypts the vault online and resumably, opens a sample under the new DEK, and fails while rows remain under the old one; rehearsed by `deploy/testenv/rotate-dek.sh`. Detail below |
| `k_index` rotation | done — `rotatesvc/cmd/rotate` covers the section 10.1 runbook; dual-write in hmacsvc and tokenize; 12 tests. Detail below |
| Gateway (`gateway`) | done — TLS, authn, authz, rate limits, fixed-floor timing padding, audit; 26 tests |
| Authorised reads (`POST /v1/reveal/detokenize`) | done — engines present a workload identity token (RS256, the issuer's JWKS) instead of a credential; a grant names principal, purpose, column, class, per-request and per-window ceilings, rate and expiry, and bulk grants need two approvers; one run reveals at most `bulk_above` card numbers (default 10,000); ceilings, rate and per-run counts are kept in vaultsvc's Postgres, so gateway replicas share them and a restart keeps them; one audit line per request, allowed or refused, without values, with `op` naming the route. [User guide §3](docs/user-guide.md#reveal--authorised-reads-for-engines) |
| Grant check (`POST /v1/reveal/check`) | done — answers whether a grant covers a principal, purpose, column and class, with its expiry, ceilings, remaining volume and approver count; charges nothing; audited |
| Sealed export under a grant (`POST /v1/reveal/export`) | done — the gateway authorises the export against the grant (volume charged, refunded for tokens the vault does not hold; approvals from the grant's `approved_by`, and a grant without two approvers held to `bulk_above` of exports per window), refuses any recipient key the grant does not name, calls vaultsvc's `/v1/export` with its own credential and streams the HPKE-sealed artifact back with `X-Rows`/`X-Missing-Count` trailers. The recipient opens it with `envtool -open` |
| Cross-service audit correlation | done — one request id joins the gateway and service trails |
| HashiCorp Vault key provider | done — KV v2, AppRole, stdlib HTTP only |
| Keys in a KMS (`-key-set`) | done, optional — `k_index` and the DEK as a set of ciphertext that HashiCorp Vault Transit, Ranger KMS, AWS KMS, Google Cloud KMS or Azure Key Vault opens at start, and that moves from one to another with approval ([ADR 0001](docs/adr/0001-keys-wrapped-by-a-kms.md)). Tested against a real Vault and a real Ranger KMS; the clouds' in Artio Keyring, against simulated servers and not yet against the real services |
| TLS between services | supported — TLS 1.3 via `core/tlsconf` (`-tls-cert`, `-tls-key`, `-client-ca`), and the tokenize service refuses to listen beyond loopback without `-client-ca`; the test environment runs it on every link between services |
| Observability | done — JSON logs with request ids, Prometheus metrics, `/live` and `/ready`, optional OTLP tracing |
| Containerised test environment (`deploy/testenv`) | done — `verify.sh` runs 24 checks; DR drill, failback, rotation rehearsal |

### `k_index` rotation

What exists in code:

- **CLI** — `rotate` subcommands `watermark` (A1), `build` (A3–A5, online),
  `verify` (B3, the gate), `swap` (B4), `smoke` (B5), `rollback`, `drop-v1`
  (C4) and `verify-checksums`. `swap` re-runs the gate before acting and fixes
  the v2 identity sequence inside the swap transaction. Step C5, destroying
  `k1`, is a Vault operation and has no subcommand.
- **Dual-write (A2)** — `hmacsvc -dual-write-versions` and
  `tokenize -dual-write-table -dual-write-key-version`; a half configuration is
  refused at startup ([deviations §12](docs/deviations.md)).
- **Tests** — 12 in `rotatesvc/rotate_test.go` and 4 dual-write tests in
  `tokenizesvc/batch/dualwrite_test.go`. They need live Postgres and skip
  without `TOKENIZATION_TEST_DSN`; CI sets it, so they run there. `drop-v1`
  has no automated test.
- **Rehearsal** — `deploy/testenv/rotate.sh` walks A1 to B5 against the
  containerised stack. It is not run in CI.

`rotatesvc` is the one component that holds both `k_index` and the DEK, as
section 10 requires. It is a short-lived operator tool, not a service: run it
on the crypto node and do not leave it running.

```sh
export ROTATE_DSN_FILE=/run/credentials/rotate/dsn   # owner-only, mode 0400
W=$(rotate watermark -partitions 64)                       # A1
# from the first install on: hmacsvc -key-version 1, or a restart after v2 is written serves v2, which is refused
# A2: hmacsvc -key-version 1 -dual-write-versions 2
#     tokenize -dual-write-table pan_index_v2 -dual-write-key-version 2
rotate build   -watermark $W -k2-version 2 -shard-dir ...  # A3-A5, online
rotate verify  -k2-version 2 -sample 1000                  # B3
rotate swap    -k2-version 2 -shard-dir ...                # B4
rotate smoke   -k2-version 2                               # B5
rotate drop-v1 -k2-version 2                               # C4, after the soak
```

Each further rotation needs a next index of a new name: `tok-schemagen -suffix _v3`, `rotate
-v2-table pan_index_v3`, `tokenize -dual-write-table pan_index_v3`. `rotate abandon` gives a
rotation up before its swap.

With `-key-set`, give `rotate` that flag as the services have it, and make `k2` with
`tok-keys set add -kind k_index`.

### Keys in a KMS

```sh
# Once, on a machine that is not the vault's: whoever approves later moves.
tok-keys set approver-new -kms vault-transit -kms-key transit/custody-approver -identity approver.d -approver-key approver.key > approver.pub

# On the vault host. The logins are directories with a kms.env: vault.d/k_index and vault.d/dek
# may open, custodian.d may create. ID is the vault's; -from names each version there is.
ID=$(psql -Atc 'SELECT vault_id FROM custody_vault')     # tok-schemagen -key-custody makes the table
P=$(tok-keys set init -base /etc/tokenization/keys -dsn-file … -vault-id $ID -from k_index.1 -from dek.1 -from-vault-addr https://… … \
      -kms vault-transit -kms-key k_index=transit/custody-index -kms-key dek=transit/custody-dek -identity vault.d -custodian custodian.d -approver "$(cat approver.pub)")
tok-keys set activate -base /etc/tokenization/keys -dsn-file … -prepared "$P"

hmacsvc  -key-set /etc/tokenization/keys/active/current -key-version 1 …
vaultsvc -key-set /etc/tokenization/keys/active/current …
```

`tok-keys set` without a command lists the others: `add`, `remove` and `rewrap` for
rotations, `request-switch`, `switch`, `back` and `retire` to move the vault to another KMS
with its approver's signature. No key is ever shown. The settings of each KMS are in
[Artio Keyring's documentation](https://github.com/xogtatech/artio-keyring#keks-in-a-kms).

The KMS is asked when a service starts and never again, so an outage of it stops
nothing that runs. A service started during one exits after 45 seconds, and
starts by itself once the KMS is back if its supervisor restarts it. When the
database fails over, send `vaultsvc` a `SIGHUP`: it moves to the database its DSN
file names, with the DEK it holds.

Moving an installed vault, step by step, with when the keys in Vault's KV may be
deleted, is in [ADR 0001](docs/adr/0001-keys-wrapped-by-a-kms.md).

### DEK rotation

The DEK seals every card number in the vault. Rotating it re-encrypts each
row under the new version, online: tokens do not change, the index does not
move, and callers see nothing. It needs only the DEK, never `k_index`, so it
runs as a one-shot mode of the vault service itself, on the node that already
holds the DEK, under the vault service's own Vault policy.

```sh
vault kv put secret/tokenization/dek key=...    # 1. a new KV version is DEK v2
vaultsvc ... -dek-versions 1,2                  # 2. restart the service: new cards sealed under v2,
                                                #    old ones still open under v1
vaultsvc ... -dek-versions 1,2 -rotate-dek \    # 3. re-encrypt the v1 rows while the service serves
  -rotate-from 1 -rotate-operator <who>
vaultsvc ... -dek-versions 2                    # 4. retire v1, once no retained backup needs it
```

Step 3 streams the table one row of plaintext at a time, zeroed after each,
and writes nothing to disk. It then opens a sample under the new DEK
(`-rotate-verify`, 1000 rows) and exits non-zero while any row remains under
the old version, so it is safe to run again: it resumes. The operator named
by `-rotate-operator` and the counts go on the audit trail.

- **Tests** — `TestDEKRotation`, `TestRotationIsResumable`,
  `TestVerifyVersionAfterRotation` and `TestMixedDEKVersionsAreReadable` in
  `vaultsvc/vault_test.go`, against Postgres.
- **Rehearsal** — `deploy/testenv/rotate-dek.sh` runs steps 1 to 4 against
  the containerised stack and checks that every card detokenises unchanged,
  before and after v1 is unloaded. It is not run in CI.

### Invariant coverage

The seven invariants in the design's appendix, and the tests that check them:

| Invariant | Where |
|---|---|
| Same PAN always yields the same token | `TestSamePANSameToken`, `TestCompactionPreservesResolution` (restarts and compactions). Across rotation: `rotatesvc.TestRotationPreservesEveryMapping` checks every PAN resolves to its v1 token through the v2 table and the v2 shards; `tokenizesvc/batch.TestDualWriteKeepsGenerationsInLockstep` checks that cards assigned under dual-write reach the same token through v2. The path through the running services after a swap is exercised only by `rotate.sh` |
| No token is ever assigned to two PANs | `TestNoTokenAssignedTwice` — the vault's `PRIMARY KEY (token)` |
| No PAN ever receives two tokens | `TestIntraBatchDeduplication`, `TestConcurrentBatchesConverge` |
| Delta reconstructs exactly after an unclean restart | `shard.TestDeltaSurvivesUncleanRestart`, `TestDeltaReconstructsFromPostgres`, `TestWatermarkOnlyMovesForward` |
| No output emitted before its mapping is confirmed on DR | `TestEmittedTokensExistOnDR`, `TestNoTokensEmittedWhileStandbyIsDown`, `TestPrimaryDeathNeverStrandsAnEmittedToken` (`make dr-up && make test-dr`) |
| Token-not-found alerts fire | `vaultsvc.TestTokenNotFoundIsAnError`, `TestFetchNotFoundIsNot200`, `TestNotFoundReportIsBounded` |
| Rotation preserves every mapping | `rotatesvc.TestRotationPreservesEveryMapping`, `TestUniqueViolationHaltsTheBuild` |

## What it does not do

Every departure from the design is in [`docs/deviations.md`](docs/deviations.md);
the main exclusions are these.

- **Card numbers only.** It tokenizes PANs of 12 to 19 digits and nothing
  else; other sensitive columns belong to Artio Keyring (per-person
  encryption) or the protection modes in Artio Ingest.
- **Tokens are not format-preserving.** A token is 64 random bits, written as
  16 hex characters, and carries nothing about the card (no BIN, no last four,
  no Luhn digit), so a column typed as a card number must change type. Where a
  card-shaped value is required, use format-preserving encryption (Artio
  Ingest's `fpe` mode) instead.
- **Files are flat Parquet or Avro only.** Nested groups, repeated fields and
  non-string key columns are refused, and a cell is capped at 1 MiB: every
  type accepted is more decoder to attack
  ([deviations §21](docs/deviations.md)). Other formats are read by the
  caller and sent through the API.
- **A KMS holds the keys at rest, not in use.** Keys come from HashiCorp Vault
  (KV v2, AppRole) by default, a KMS with `-key-set`, or a key file for
  development only. In each case the services hold them in locked memory while
  they run. There is no PKCS#11: an HSM is reached through a KMS that uses one
  ([ADR 0001](docs/adr/0001-keys-wrapped-by-a-kms.md)). Vault's own replication, DR promotion and
  unseal ceremony are the Vault team's and are not tested here
  ([deviations §13, §17](docs/deviations.md)).
- **Not built:** verified deletion of export artifacts; a command or route for
  DEK rotation (the library exists); the file landing zone (authenticated
  drop, scheduling), which is deployment work.
- **Memory hygiene** does not exist on macOS; it is exercised only by
  `make test-linux`, `make test-hygiene` and the containers. Key material still
  reaches the Go heap in three places the hygiene does not cover
  ([deviations §5](docs/deviations.md)).
- **The test environment** runs Vault in dev mode (in memory, auto-unsealed,
  known root token); its service links are TLS with a CA made fresh by
  `up.sh`.
- **Not run in CI:** the containerised environment under `deploy/testenv` (its
  checks, drills, failback and rotation rehearsal), the load rig
  (`ARTIO_CUSTODY_LOAD`), and HashiCorp Vault itself, which the tests reach
  only through fakes. CI runs `ci/check.sh` against PostgreSQL 17 and 18, and
  `make dr-up && make test-dr`.
- **Audits** are internal only: [`docs/security-audit.md`](docs/security-audit.md)
  and [`docs/pentest.md`](docs/pentest.md). Neither is a third-party test.

## Forked dependencies

One Go module is forked and one package is third-party source, vendored and
modified:

| Dependency | Upstream base | Why it is forked | Exit condition |
|---|---|---|---|
| `github.com/xogtatech/avro/v2` v2.32.0 (required by `fileio`, own module path) | hamba/avro v2.31.0 (MIT) | Backported fixes for GO-2026-5046, GO-2026-5047 and GO-2026-5048; upstream is archived with no fixed release | A fixed hamba/avro release |
| [`core/gcmsiv`](core/gcmsiv/PATCHES.md) | tink-crypto/tink-go v2.7.0, `internal/aead` AES-GCM-SIV and POLYVAL (Apache-2.0) | The vault encrypts each PAN with the token as the GCM-SIV nonce, never stored. No importable Go implementation takes a caller's nonce: the standard library has no GCM-SIV, Tink's public wrapper draws its own nonce and prepends it, and the code underneath is `internal/`. The copy makes the nonce a parameter, matches `cipher.AEAD`, zeroes failed plaintext and derived keys, and cuts allocations; the RFC 8452 primitives are untouched and the Wycheproof suite passes | AES-GCM-SIV with a caller-supplied nonce in the standard library or `x/crypto`. Not proposed upstream; Tink keeps nonce generation internal by design |

[PATCHES.md](core/gcmsiv/PATCHES.md) lists every change and how to re-sync;
[`docs/deviations.md` §4](docs/deviations.md) is the design record. The diff
is against an AEAD and has not had an independent crypto review.

## Layout

Seven Go modules in one `go.work`: `core`, `hmacsvc`, `tokenizesvc`,
`vaultsvc`, `rotatesvc`, `gateway` and `fileio`. Each service requires
`core` at a tagged release (`core/vX.Y.Z`) and is tagged itself
(`<module>/vX.Y.Z`), so it also builds standalone, e.g.
`go install github.com/xogtatech/artio-custody/vaultsvc/cmd/vaultsvc@latest`.
`fileio`'s tools install the same way from `fileio/v1.6.3` on
(`go install github.com/xogtatech/artio-custody/fileio/cmd/...@v1.6.3`): the
Avro fork has its own module path and is required like any module.

```
core/         shared library, no dependencies outside the standard library
  pan/ gcmsiv/ keys/ index/ token/ pg/ shard/ hmacwire/ envelope/ tlsconf/ fault/
  cmd/schemagen  cmd/shardinit  cmd/envtool
hmacsvc/      holds k_index; Unix socket only                 cmd/hmacsvc
tokenizesvc/  holds the lookup structure, no keys              cmd/tokenize
  api/ batch/ pgstore/ vaultclient/
vaultsvc/     holds the DEK                                    cmd/vaultsvc
  vaultstore/
rotatesvc/    holds both keys, transiently (section 10)        cmd/rotate
gateway/      the single entry point; holds no key material    cmd/gateway
fileio/       parquet/avro parser; imports no key
  cmd/filetokenize  cmd/fileexport  cmd/feedgen
deploy/       Dockerfile, postgres/schema.sql (generated), testenv/
```

## Build and test

```sh
make all              # fmt, vet, test -race (every module except fileio)
ci/check.sh           # gofmt, vet, build, test -race over all seven modules
make bench            # crypto throughput
make build-ucs        # linux/amd64 with CGO disabled
make cgo-audit        # fails if anything pulls in CGO
make test-linux       # full suite on linux/arm64 in a container
make test-hygiene     # memory hygiene with and without CAP_IPC_LOCK
```

`ci/check.sh` needs network access to the Go module proxy (the modules
`go.mod` pins, and the toolchain it names if the local Go is older); for an
air-gapped run, fill the module cache first and run it with `GOPROXY=off`.
It also reads artio-ingest's `docs/proxy-conformance.json` from
raw.githubusercontent.com to compare
`core/netproxy/testdata/proxy-conformance.json` against; without that
access the step fails rather than passes.

Against live Postgres:

```sh
make db-up            # single primary on :55533 (override with PGPORT=...)
make db-schema        # generate and apply the schema
make db-verify        # SQL-level invariant checks
make test-integration # store, batch and rotation tests
make test-faults      # fault injection (build tag faultinject)
make db-down

make dr-up            # primary + synchronous standby on :55543 and :55544
make dr-schema
make test-dr          # section 9 ordering rule, including killing the primary
make dr-down
```

The containerised environment — real Vault, Postgres primary and standby, each
service in its own container on segmented networks:

```sh
./deploy/testenv/up.sh
./deploy/testenv/verify.sh    # 24 checks
./deploy/testenv/runall.sh    # every suite, drills, failover and failback
./deploy/testenv/down.sh
```

## Run locally

Four processes plus Postgres, started in this order:

```sh
make db-up && make db-schema
go run ./core/cmd/shardinit -dir ./var/shards -partitions 64

go run ./hmacsvc/cmd/hmacsvc -socket ./var/hmac.sock -key-file ./var/keys.txt \
    -dev-allow-unprotected-memory

VAULT_DSN_FILE=./var/vault-dsn go run ./vaultsvc/cmd/vaultsvc -addr 127.0.0.1:8443 \
    -key-file ./var/keys.txt -principals ./var/vault-principals.json \
    -dev-allow-unprotected-memory -dev-allow-plaintext

TOKENIZE_DSN_FILE=./var/tokenize-dsn VAULT_CREDENTIAL_FILE=./var/vault-credential go run ./tokenizesvc/cmd/tokenize \
    -addr 127.0.0.1:8081 -hmac-socket ./var/hmac.sock -shard-dir ./var/shards \
    -dev-allow-unreplicated -dev-allow-plaintext

go run ./gateway/cmd/gateway -addr 127.0.0.1:8080 \
    -principals ./var/gw-principals.json -upstream-credentials ./var/gw-upstream.json \
    -tokenize-floor 100ms -dev-allow-plaintext
```

- **Secrets.** Key material comes from HashiCorp Vault or a 0600 key file.
  Credentials come from files: the services refuse such a file if it is
  group- or world-readable, and by default they refuse the inline forms (the
  plain variable, or the flag without `-file`), because anything that can read
  the process environment or list processes can read those. The refusal names
  the variable or flag and the file form to use instead. Where a file truly
  cannot be provided, `-allow-env-secrets` (or `ARTIO_ALLOW_ENV_SECRETS=1`, the
  name every Artio component honours) accepts the inline forms, and each logs
  one startup warning naming it. `-require-secret-files` and
  `ARTIO_REQUIRE_SECRET_FILES=1` are still accepted, as aliases of the
  default; set together with the opt-in, they win. A credential given both
  ways is always a startup error.

  | Credential | File form | Inline form (refused unless `-allow-env-secrets`, then warned) | Read by |
  |---|---|---|---|
  | AppRole secret_id | `VAULT_SECRET_ID_FILE`, `-vault-secret-id-file` | `VAULT_SECRET_ID`, `-vault-secret-id` | hmacsvc, vaultsvc, rotate |
  | Static Vault token | `VAULT_TOKEN_FILE`, `-vault-token-file` | `VAULT_TOKEN`, `-vault-token` | hmacsvc, vaultsvc, rotate |
  | Vault-service store credential | `VAULT_CREDENTIAL_FILE`, `-vault-credential-file` | `VAULT_CREDENTIAL`, `-vault-credential` | tokenize |
  | Batch tokenize bearer | `TOKENIZE_BATCH_CREDENTIAL_FILE`, `-credential-file` | `TOKENIZE_BATCH_CREDENTIAL`, `-credential` | filetokenize |
  | Export bearer | `VAULT_EXPORT_CREDENTIAL_FILE`, `-credential-file` | `VAULT_EXPORT_CREDENTIAL`, `-credential` | fileexport |
  | Postgres DSN with a password | `TOKENIZE_DSN_FILE` / `VAULT_DSN_FILE` / `ROTATE_DSN_FILE`, `-dsn-file` | `TOKENIZE_DSN` / `VAULT_DSN` / `ROTATE_DSN`, `-dsn` | tokenize / vaultsvc / rotate |
  | Opt in to inline secrets (a switch, not a secret) | | `ARTIO_ALLOW_ENV_SECRETS=1`, `-allow-env-secrets` | all of the above |

  A DSN without a password (`passfile=` / `PGPASSFILE`, or certificate auth)
  is configuration and may stay inline in either mode. Variables a library
  reads by itself, such as libpq's `PGPASSWORD`, are out of the services'
  reach: nothing here refuses them, so do not set them. See
  [`docs/implementation-guide.md`](docs/implementation-guide.md) and
  [deviations §24](docs/deviations.md).
- **`-dev-*` flags** stand in for production controls that cannot be met on a
  laptop, and none is the default. Without them, hmacsvc and vaultsvc refuse to
  start where memory cannot be locked, vaultsvc, tokenize and the gateway
  refuse to serve without TLS, and tokenize refuses to assign without a
  confirmed synchronous standby.
- **A 503 for new cards right after a standby reconnects is normal, once.** It has
  to show that it follows before it counts. Send the request again.
- **Observability.** `-admin-addr` (or `ADMIN_ADDR`) serves `/metrics`, `/live`
  and `/ready`. Tracing starts when `OTEL_EXPORTER_OTLP_ENDPOINT` is set;
  `LOG_FORMAT=text` gives plain logs. hmacsvc has no listener and logs text on
  purpose.

## Conventions

- `core` has no dependencies outside the standard library, test dependencies
  included. Keep it that way.
- The schema is generated by `core/pg` from the same routing function the
  services use. Edit `core/pg/schema.go` and regenerate (`make schema`); do not
  edit `deploy/postgres/schema.sql`.
- `UNIQUE (pan_hmac)` stays exactly one column, or `ON CONFLICT (pan_hmac)`
  stops matching.
- Parallelism is configuration, never a constant.

## Platform releases

This repository keeps its own semver releases. Artio is also released as one
platform, tagged on [artio](https://github.com/xogtatech/artio): `v1.0.0`
for GA, `v1.0.0.100` for its first service pack, `v1.0.0.101` for that
service pack's first cumulative hotfix. Every artifact of one platform drop
carries `<this repository's version>.<platform>.<service pack>-<build>`, the
way Cloudera Runtime's hadoop-common `3.1.1.7.3.1.700-158` does: v1.5.0 in Artio 1.0.0 GA, build 1, is `1.5.0.1.0.0.0-1`.
Each service and tool prints it with `-version` (`tok-rotate -version`
too), stamped at link time into `main.version` by the estate release.
The build number and every part's release are in the umbrella's
`platform.json`; `scripts/platform.py` there prints each full version.

## Licence

**Business Source License 1.1**, converting to Apache-2.0 four years after
each version's first public release ([LICENSE](LICENSE)). You may read the
source, audit it, modify it, and run it anywhere for development, testing and
evaluation. Production use is free for an organization that, with its
affiliates, has fewer than 50 employees and less than US$50 million in annual
revenue, including processing its customers' data; any other production
deployment needs a commercial licence from Xogta Technologies Limited. No one
may offer it to third parties as a hosted service under the grant.

Commercial licences, pilots and questions: contact@xogtatech.com.
Vulnerabilities: security@xogtatech.com ([SECURITY.md](SECURITY.md)).

## Links

- [`tokenization-design.md`](tokenization-design.md) — the design
- [`docs/implementation-guide.md`](docs/implementation-guide.md) — deploying and
  operating the platform
- [`docs/user-guide.md`](docs/user-guide.md) — for application teams: the API,
  the file paths, error handling
- [`docs/deviations.md`](docs/deviations.md) — every departure from the design
- [`docs/security-audit.md`](docs/security-audit.md),
  [`docs/pentest.md`](docs/pentest.md) — internal audit and penetration test
- [`SECURITY.md`](SECURITY.md) — reporting a vulnerability
- [`docs/history/`](docs/history/) — earlier README material: measurements,
  rehearsal output, the DR drill narrative
