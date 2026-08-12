# Contract Scaffolding & Pipeline Orchestration — Design v1

Working name for the orchestrator binary: **`parq`** (umbrella CLI:
`parq scaffold`, `parq run`, `parq status`). Naming open — see Open
Questions.

## 1. Principle

The tool family (copyparq, pullparq, cloudcopy, pushparq) already speaks a
common protocol: **manifests**. Every step emits one; every consumer
verifies one.

**The contract is per JOB; the manifest is per RUN.** The dividing test:
anything needed *during every runtime* (schema, keys, SCD semantics, DQ
rules) lives in the contract; anything that is an *outcome of one run*
(file digests, record counts, durations) lives in the manifest. A contract is the
durable definition of one table's pipeline — source, **schema**,
destination, policy — versioned in git and changed deliberately (schema
evolution is an occasional, reviewed event, not a daily occurrence). A
manifest is the runtime record of what one execution actually did. The
runner compares run evidence against the contract's declaration; the
orchestrator adds no data-plane code — it is intent → invocation →
evidence → comparison.

Tools stay independent, single-purpose binaries (exec model, Unix
composition). The orchestrator never imports their internals; it invokes
them and reads their manifests. Anything usable standalone stays usable
standalone.

## 2. Contract schema (v1, YAML, one file per table)

```yaml
contract: 1
name: customer                     # unique within the repo
labels: { domain: retail }         # free-form

source:
  kind: sql                        # sql | snapshot | unload | files
  engine: db2                      # sql/snapshot kinds
  dsn_ref: env:CUSTOMER_DSN        # ALWAYS indirection, never a secret
  table: RETAIL.CUSTOMER           # or query: SELECT ...
  lineage:                         # optional physical OpenLineage identity
    namespace: db2://prod.example/RETAIL
    name: RETAIL.CUSTOMER
  # kind: unload                   # mainframe path
  # loadcard: /land/customer.ctl
  # data: /land/customer.dat
  # code_page: cp037
  # kind: files                    # pre-existing Parquet (shop-shipped,
  # path: /land/customer/*.parquet #   or engine-exported e.g. CETAS)

extract:                           # optional tuning (sql/snapshot kinds)
  parallel: 8
  partition_column: CUSTOMER_ID
  watermark_column: UPDATED_TS     # presence => incremental runs

schema:                            # THE core promise of the contract.
  fields:                          # scaffold-generated; evolves by
    - {name: CUSTOMER_ID, type: integer, nullable: false}   # deliberate
    - {name: NAME, type: varchar(120), nullable: true}      # git-reviewed
    - {name: BALANCE, type: decimal(11,2), nullable: true}  # change
    - {name: UPDATED_TS, type: timestamp, nullable: true}
  # fingerprint is COMPUTED from fields at load time (never stored — a
  # stored copy could disagree with the fields it summarizes)

transfer:                          # ABSENT => extract-ingest flow
  provider: azure                  # azure | aws | gcs | s3compat
  bucket: myaccount/raw
  dest_path: customer
  backend: native                  # native | azcopy | rclone (default: platform rules)
  auth_ref: vault:secret/data/customer-transfer

destination:
  format: iceberg                 # iceberg | delta
  catalog:
    provider: rest                # rest | polaris | unity | glue | sql | hive | path
    uri: https://catalog.example.com
    props_ref: env:CATALOG_PROPS   # k=v,k=v — credentials via env
  table: raw.customer
  lineage:                         # optional; catalog URI + table inferred
    namespace: https://catalog.example.com
    name: raw.customer
  load:
    mode: append                   # default; transform layer owns SCD
  landed_prefix: abfss://raw@myaccount.dfs.core.windows.net/customer
                                   # append: where transfer landed files

dq:                                # evaluated EVERY run, results into the
  rules:                           # run manifest
    # ROW-LEVEL (primary tier — open vocabulary, O(1) memory, pure CPU,
    # evaluated per row in the streaming pass):
    - {check: not_null, columns: [CUSTOMER_ID, UPDATED_TS], on_fail: fail}
    - {check: accepted_range, column: BALANCE, min: 0, on_fail: warn}
    - {check: accepted_values, column: STATUS, values: [A, I, C], on_fail: fail}
    - {check: matches_pattern, column: EMAIL, pattern: '.+@.+', on_fail: warn}
    - {check: max_length, column: NAME, value: 120, on_fail: warn}
    # AGGREGATE (closed tier — deliberately limited variety):
    - {check: unique, columns: [CUSTOMER_ID], scope: batch, on_fail: fail}
    - {check: row_count_min, value: 1, on_fail: fail}
    - {check: row_count_delta_pct_max, value: 50, on_fail: warn}
                                   # vs previous run (from state history)

policy:
  schema_check: fingerprint        # fingerprint (exact) | names
  on_drift: fail                   # v1: fail; evolve semantics later

run:
  flow: extract-transfer-ingest    # optional; inferred when omitted
```

Raaga owns schedules, retries, calendars, dependencies, and backfills. The
contract describes one execution and contains no scheduler expression.

`catalog.type` remains accepted as a legacy alias for `catalog.provider`.
Polaris and Unity Iceberg catalogs use Iceberg REST. Delta append supports a
direct local/S3 table path; Unity Delta requires trusted resolution of
`delta.table-uri`, and S3 Delta requires a DynamoDB `delta.log-store-table`.

With a Raaga execution context, every governance bundle also carries standard
OpenLineage 2.0.2 `START` and terminal `COMPLETE`/`FAIL` run events. Input and
output datasets include the contract schema facet. Source and destination
`lineage` overrides require both `namespace` and `name`; when omitted, `parq`
infers identities without resolving or recording credential values. Raaga can
collect them through `/projects/{project_id}/governance/openlineage` and forward
them from the trusted side of the isolation boundary.

**Drift detection is the comparison of per-run evidence against the
per-job declaration**: each run, the extraction manifest's fingerprint is
compared to the fingerprint computed from the contract's schema block.
Mismatch → `on_drift` policy (v1: fail loudly).

**Evolution workflow** (deliberate, not automatic): source evolves → next
run fails with a precise field-level diff → operator refreshes the schema
block (`parq scaffold --refresh-schema contracts/customer.yaml`, which
re-derives it from a fresh manifest or source introspection) → git diff
shows exactly what changed → review, merge, re-run. The contract's git
history IS the table's schema history.

Type vocabulary, honestly: fingerprint comparison is exact-match over
(NAME, type, nullable) tuples, so the contract's type strings must match
the extraction mode's rendering — which is why the schema block is
scaffold-generated, not hand-authored. `schema_check: names` remains the
looser mode where that guarantee is inconvenient (e.g. hand-migrated
contracts).

## 3. The three flows

Flow inference: `source.kind: files` without transfer → **ingest-only**;
files with transfer → **transfer-ingest**; connected sources without transfer
→ **extract-ingest**; otherwise → **extract-transfer-ingest**. Explicit
`run.flow` overrides. Legacy `direct` and `ingest` values normalize to the
canonical names.

### 3.1 extract-ingest
Host reaches both the source and the catalog/object storage.
```
pullparq (sql|snapshot|unload) → local Parquet + manifest
pushparq (append|upsert) -input-manifest <m>
```
- upsert: supported today (pushparq lands batch files via table FileIO).
- append: requires the ONE tool enhancement this design asks for:
  `pushparq append -local` — upload manifest parts through table FileIO
  (the WriteFile path upsert already uses), then AddFiles. Small, uses
  existing seams.

### 3.2 extract-transfer-ingest
```
pullparq → local Parquet + manifest
cloudcopy → provider/bucket/dest_path (native backend on AIX)
pushparq append -object-prefix <landed_prefix> -input-manifest <m>
```
cloudcopy records the pullparq manifest digest as its transfer input
identity (manifest handoff — designed earlier, wiring listed in §7).

### 3.3 transfer-ingest (files pre-exist)
Sources: shop-shipped UNLOAD datasets, vendor extracts, engine-side
exports (CETAS). Two sub-cases:
- EBCDIC/unload input: `pullparq unload` (copyparq engine) converts
  first — this is "extract" in the decode sense but no source connection.
- Parquet-ready input: straight to transfer (or already in storage →
  degenerates to ingest-only; CETAS manifests carry external_location
  and pushparq registers files with zero movement).

## 3.5 Load semantics and DQ — where they execute

**SCD2** is a pushparq load mode on the SAME copy-on-write engine as
upsert — the row transform differs, the machinery does not: matched
current rows are REWRITTEN with `effective_to = new effective_from` and
`current_flag = false` (instead of dropped, as upsert does), and incoming
rows land as new versions with `effective_to = end_of_time`. Change
detection against `track_columns` decides whether a matched key produces
a new version at all (unchanged dimensions => no-op). One
ReplaceDataFiles commit, same pruning rules, same layout advice. This
stays within the platform's "change captures only" rule — SCD2 *is* a
change-capture materialization.

**DQ rules follow the platform's CPU thesis: mostly row-level,
enforceable by the CPU in the streaming pass; aggregates are a closed,
limited set by design.**

- **Row-level tier (primary, open vocabulary):** not_null,
  accepted_range, accepted_values, matches_pattern, max_length — pure
  per-row predicates, O(1) memory per rule, evaluated in the SAME Arrow
  scan pushparq already performs pre-commit (for upsert, fused with the
  key-set build: one pass produces keys AND verdicts). Adding a new
  row-level check is cheap and stays cheap at any batch size.
- **Aggregate tier (closed, limited variety):** exactly three —
  unique-in-batch (hash set, the same memory class as the upsert key
  set), row_count_min (a counter), and row_count_delta_pct_max
  (runner-side, from prior run state). No open-ended aggregate
  framework, no group-bys, no cross-table referential checks — those
  belong to a query engine, not an ingest gate.

Batch-tier failures abort PRE-COMMIT — bad data never lands. Results
(pass/warn/fail per rule, with failing-row counts) are recorded in the
run manifest every run.

## 4. `parq scaffold` — contract generation

Three evidence sources, in order of preference:

1. **from-manifest** (best): `parq scaffold --from-manifest m.json`
   Reads a pullparq manifest → source kind/mode, fields (for key
   suggestions), fingerprint (offered as the pin), watermark column.
   Workflow: run one ad-hoc pullparq extract, scaffold from the evidence.
2. **from-source**: `parq scaffold --engine postgres --dsn-ref env:X --table T`
   LIMIT-0 preflight for columns; primary-key introspection per engine
   where cheap (pg_catalog, sys.indexes; else user fills `keys`).
3. **from-loadcard**: `parq scaffold --loadcard customer.ctl`
   db2 LOAD-card parse (copyparq) → fields, null indicators → contract
   with `kind: unload` skeleton.

All three scaffold sources populate the **schema block** (they already
possess the fields — that is most of what scaffolding is for). Scaffold
writes `contracts/<name>.yaml` with destination/transfer stubs marked
`# TODO`. Contracts live in a git repo — review, diff, approve:
the GitOps model, no contract database.

## 5. `parq run` — execution semantics

```
parq run contracts/customer.yaml [--full | --incremental] [--since latest]
```

1. Resolve flow; resolve `*_ref` indirections (env:, file:, vault:) and
   pass secrets to tools via ENV ONLY (never argv).
2. Execute steps by exec-ing tool binaries; each step's manifest is
   verified (digests) before the next step consumes it.
3. Emit a **run manifest**: contract name+digest, flow, per-step tool
   versions + manifest paths + digests, timestamps, outcome. The run
   manifest is the chain-of-custody root for the run.
4. State: `state/<contract>/runs/<ts>/` holds step manifests; `latest`
   symlink enables `--since latest` (watermark continuation via
   pullparq's -since-manifest). Filesystem state only — no database.
5. Resume: re-running a failed run re-executes from the first step whose
   manifest is missing/unverified; completed steps are skipped
   (idempotent by manifest evidence).

`parq status` reads state dirs: last run per contract, watermark,
fingerprint drift vs pin.

## 6. Secrets

`*_ref` grammar: `env:VAR` | `file:/path` | `vault:secret/data/x#key`.
The runner resolves at execution time and injects via environment.
Contracts are safe to commit by construction. Vault resolution reuses the
approach proven in cloudcopy (AppRole/Token/K8s auth).

## 7. Tool enhancements this design requires (small, listed honestly)

1. `pushparq append -local` — upload local manifest parts via table
  FileIO before AddFiles (enables the extract-ingest flow's append).
2. cloudcopy: accept `-input-manifest` and record its digest in the
   transfer manifest (closes the extract→transfer chain link; designed
   earlier, unwired).
3. pullparq/pushparq: `-quiet`/`-json` output mode for runner parsing
   (exit codes + manifest paths are the contract; human text stays).

4. pushparq: `scd2` load mode — RewriteExpire on the existing CoW
   engine (modify matched rows' SCD columns instead of dropping) +
   version-insert with effective/current columns; `track_columns`
   change detection.
5. pushparq: batch-scoped DQ evaluation pre-commit (`-dq-rules` from the
   contract via the runner); rule results emitted in its manifest.

Schema-in-contract also unlocks **table provisioning**: `parq provision`
can CREATE the destination Iceberg table from the contract's schema
(needs a contract→Iceberg type mapping table). Phased after the runner —
listed here because it is a capability the schema decision enables, not
an accident.

## 8. Out of scope for v1 (named so they're decisions, not omissions)

- Schema evolution semantics (`on_drift: evolve`) — policy engine phase.
- Scheduling — Raaga owns schedules, retries, calendars, dependencies,
  identities, alerting, and backfills. `parq` keeps single-run semantics
  (drift, DQ, native manifests, state) and emits a transport-neutral Raaga
  governance bundle. Contracts do not carry a second scheduler's hint.
- Backfill orchestration — the standalone one-time transfer tool composes
  with contracts later (`parq run --tool backfill`).
- Multi-table transactions, dependency DAGs between contracts.

## 9. Open questions

1. Orchestrator naming/branding (working name `parq`).
2. Contract repo conventions: one repo per environment vs per domain?
3. Key introspection depth in scaffold (PK lookup per engine vs always
   manual)?
4. SCD2 target columns (`EFFECTIVE_TO`, `IS_CURRENT`): should
   `parq provision` create them automatically from the contract (my
   inclination: yes — the contract knows them), and should the schema
   block list them or treat them as load-owned metadata columns?
5. ~~DQ rule vocabulary scope~~ RESOLVED: row-level tier is the open,
   primary vocabulary; aggregates closed at three; referential checks
   are out (query-engine territory, not an ingest gate).
6. Should the run manifest also be committed to the destination table as
   a snapshot property (pushparq already records the input manifest
   digest — extending to the run digest closes the loop table-side)?
