# pushparq

Go-native Iceberg and Delta ingest: commit landed Parquet files without Spark
or a JVM. Part of the xogtatech data tooling family:
copyparq → pullparq → cloudcopy → pushparq.

## Modes

- **`pushparq append`** — zero-rewrite ingest for Iceberg or Delta. Parquet
  files must already be in table-reachable storage. Iceberg uses an AddFiles
  snapshot; Delta uses append actions in a versioned transaction log.
- **`pushparq upsert`** — copy-on-write CDC apply: builds the key set
  from the change batch, prunes the table's data files by column
  min/max bounds on the key, rewrites only affected files with matching
  rows dropped, and commits (replaced files + rewritten files + batch
  files) atomically in one `ReplaceDataFiles` update snapshot. This mode is
  Iceberg only. General SCD and merge processing belongs in the transform
  layer.

Iceberg is read-write in this platform, not append-only. The current upsert
strategy is copy-on-write and works with Iceberg table format versions 1, 2,
and 3. `iceberg-go` v0.6.0 also provides `RowDelta`, equality deletes,
position deletes, and merge-on-read delete operations for format-v2+ tables.
Those APIs are suitable for a future opt-in merge-on-read strategy, where
lower write amplification is worth the added read amplification and delete-file
compaction requirements. They do not replace the current atomic update path.

## Formats and catalogs

| Table format | Catalog provider | Append | Upsert |
| --- | --- | --- | --- |
| Iceberg | REST, Polaris, Unity Catalog, Glue, SQL, Hive | Yes | Yes |
| Delta | Direct path (`file`, `s3`) | Yes | No |
| Delta | Unity Catalog with resolved `delta.table-uri` | Yes | No |

Polaris and Unity Catalog's Iceberg interfaces are normalized to the Iceberg
REST protocol while their provider identity remains in the ingest manifest.
For Unity Delta, a trusted catalog adapter must resolve the table location and
temporary storage credentials before invoking `pushparq`; pass the location as
`delta.table-uri` in catalog properties. The Unity endpoint remains
`-catalog-uri` for identity and audit.

S3 Delta commits require `delta.log-store-table=<dynamodb-table>` in catalog
properties. `pushparq` refuses S3 Delta writes without it, because object-store
rename alone is not a safe multi-writer transaction. An optional `region`
property overrides the AWS SDK region. The current Delta adapter supports
existing tables using protocol reader/writer version 1 and rejects newer table
features through `delta-go` protocol checks.

## Chain of custody

Both modes consume a pullparq manifest (`-input-manifest`): input file
digests are re-verified before ingest, the schema fingerprint is compared,
and the ingest manifest records the input manifest's `self_sha256` —
closing the extract → transfer → ingest chain end to end.

## Design rules

- No transformations. Change capture only.
- Append is the default ingestion contract. SCD is produced upstream by the
  transform layer and appended as table-ready data.
- Iceberg updates use atomic copy-on-write snapshots today. RowDelta
  merge-on-read is a distinct optimization for format-v2+ tables, not a
  requirement for update support.
- CoW performance lives on pruning: partition and/or sort tables by the
  merge key. The degenerate case (keys scattered across all files) is a
  table-layout problem and is reported, not hidden.
- Catalog properties are accepted through `PUSHPARQ_CATALOG_PROPS`; `parq`
  uses this path so resolved secrets do not appear in process arguments.
