# parq

Contract-driven orchestration for the xogtatech data tools. A contract is
the per-JOB definition of one table's pipeline — source, schema, load
semantics, DQ rules; a manifest is the per-RUN record of what actually
happened. parq turns contracts into tool invocations and compares run
evidence against the contract's declarations.

    parq scaffold -from-manifest extract.manifest.json -name customer
    parq validate contracts/customer.yaml
    parq run contracts/customer.yaml -incremental
    parq status

parq adds no data-plane code: pullparq extracts, cloudcopy transfers,
pushparq ingests. parq execs the binaries (PATH or -bin-dir), chains
their manifests, keeps filesystem state (state/<contract>/runs/<ts>,
latest symlink), performs drift detection (run fingerprint vs contract
schema) and history-scoped DQ, and emits a run manifest as the
chain-of-custody root.

Flows (inferred; run.flow overrides): source.kind=files + transfer ->
transfer-ingest; files without transfer -> ingest-only; no transfer ->
extract-ingest; otherwise extract-transfer-ingest. Legacy contract values
`direct` and `ingest` are accepted and normalized to their canonical names.

## Table destinations

Table format and catalog provider are independent contract fields:

```yaml
destination:
    format: iceberg                 # iceberg | delta
    catalog:
        provider: polaris             # rest | polaris | unity | glue | sql | hive | path
        uri: https://polaris.example/api/catalog
        props_ref: env:CATALOG_PROPS
    table: raw.customer
    load:
        mode: append
    landed_prefix: s3://warehouse/raw/customer/data
```

Omitting `format` preserves the Iceberg default. The former `catalog.type`
field remains a compatibility alias for `catalog.provider`. Iceberg supports
append and atomic copy-on-write updates through `upsert`. The current
`iceberg-go` dependency also supports row-delta merge-on-read operations for
format-v2+ tables; that is a separate future execution strategy. Delta ingest
is append-only; SCD and general merge semantics belong in the transform layer.
Delta direct paths support local files and S3. Unity Delta requires
`delta.table-uri` to be supplied by trusted catalog resolution, and S3 Delta
additionally requires `delta.log-store-table`.

`props_ref` remains an `env:`, `file:`, or `vault:` reference in the contract.
Resolved properties are passed to `pushparq` through its environment, not argv.

## Raaga scheduling

Raaga owns schedules, retries, calendars, dependencies, backfills, identities,
and alerting. `parq` remains a single-run engine and does not interpret schedule
hints from contracts. A Raaga execution supplies non-secret run context:

```json
{
    "tenant_id": "xogta",
    "project_id": "finance",
    "dataset_id": "raw.customer",
    "correlation_id": "019-run-correlation",
    "causation_id": "019-dispatch-message",
    "trace_id": "trace-01",
    "environment_id": "onprem-prod",
    "identity_audit_handle": "sha256:identity-audit-record",
    "component_version": "0.1.0",
    "definition_version": "git:abc123",
    "retention_class": "audit-7y",
    "classification": "INTERNAL"
}
```

```bash
parq run contracts/customer.yaml \
    -raaga-context dispatch/raaga-context.json \
    -evidence-out handoff/raaga-evidence.json
```

The evidence bundle contains API-ready `ArtifactReference`, `DatasetVersion`,
and `EvidenceEvent` payloads plus OpenLineage 2.0.2 `RunEvent` payloads. Each run
collects `START` and `COMPLETE` or `FAIL` events with one UUID, the physical
input and output datasets, and the contract schema facet. A trusted-side Raaga
handoff registers governance records and posts each `openlineage_events` item to
`/projects/{project_id}/governance/openlineage`. Raaga stores the standard JSON
and can forward it to another OpenLineage-compatible backend. `parq` never needs
a Raaga or lineage endpoint or token.

Dataset identities are inferred from the source kind and destination catalog.
For secret-backed sources or aliases that need a globally stable physical
identity, set both values explicitly:

```yaml
source:
    lineage: {namespace: "db2://prod.example/CORE", name: "APP.CUSTOMER"}
destination:
    lineage: {namespace: "https://catalog.example", name: "raw.customer"}
```

The namespace and name follow OpenLineage dataset naming: together they must
identify the same physical dataset across jobs. Lineage overrides contain no
credentials.

## Isolation boundary

- `extract-transfer-ingest` runs where source credentials are available and
    transfers only Parquet plus native manifests out of that zone.
- `transfer-ingest` starts from pre-existing files and manifests; it needs no
    source endpoint.
- `ingest-only` runs in the cloud zone and needs no on-prem endpoint.
- Source DSNs, cloud credentials, and catalog credentials remain environment,
    file, or Vault references. They are never written into Raaga context.
- OpenLineage events travel inside the same transport-neutral evidence bundle;
    no on-prem process calls a cloud lineage service.

For datasets governed under OCDS, register the dataset and its OCDS publication
profile in Raaga before running `parq`. The profile pins OCDS version, publisher,
license, extensions, field/codelist mapping artifacts, and publication modes.
`parq` preserves schema and run evidence; it does not claim that an arbitrary
Parquet extract is an OCDS-conformant release or record package.
