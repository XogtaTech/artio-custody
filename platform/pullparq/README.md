# pullparq

Raw database extraction to Parquet with chain-of-custody manifests.
Part of the xogtatech data tooling family, alongside
[copyparq](https://github.com/xogtatech/copyparq).

Mainframe parsing and decoding use
[`github.com/XogtaTech/gomainframe`](https://github.com/XogtaTech/gomainframe)
v0.1.1, published under Apache-2.0. copyparq supplies the Parquet sink.

No transformations. Any processing happens on the source side; pullparq
moves data and proves what it moved.

## Modes

- **`pullparq unload`** — DB2 z/OS bulk path. Consumes an UNLOAD dataset
  plus its LOAD control card (SYSPUNCH) and writes Parquet via the
  gomainframe decode engine and copyparq Parquet writer. No database connection, no drivers, no
  entitlements — a static binary reading files.
- **`pullparq sql`** — live-query path for Postgres, MySQL/MariaDB,
  SQL Server, Oracle and Sybase ASE (all pure-Go drivers, always
  available), DB2 (opt-in via `go build -tags db2sql`: CGO + IBM
  clidriver), and any ODBC engine — Teradata foremost — via
  `-driver odbc` (opt-in via `go build -tags odbcsql`: CGO + system
  ODBC + the engine's ODBC driver). Default builds stay pure-Go static.

  Teradata, honestly: the vendor's Go driver is an abandoned Go plugin,
  so online access goes through ODBC; for bulk/decommissioning
  extraction, the shop's existing FastExport/TPT export files decoded
  off-host (copyparq roadmap) are the right path — same pattern as DB2
  UNLOAD.
  `-driver` + `-dsn` select the engine; `${ENV_VARS}` in the DSN are
  expanded so passwords stay in the environment, and credentials are
  masked before the DSN enters the manifest.

- **`pullparq snapshot`** — full-table extraction via each engine's
  native bulk path, because for snapshots a server-side export beats N
  wire reads: one consistent image, engine-bypass speed, restartable
  files. Postgres: `COPY (query) TO STDOUT (FORMAT binary)` streamed
  through the protocol and decoded to Parquet (exact NUMERIC via
  base-10000 decode; dates/timestamps as strings). SQL Server 2022+:
  CETAS — the engine exports Parquet server-side to object storage and
  pullparq orchestrates + manifests (per-file digests are a documented
  gap of this path; `pushparq append` can register the files directly).
  DB2 z/OS UNLOAD is the `unload` command; DB2 LUW IXF arrives with
  copyparq's IXF support.

- **`pullparq verify`** — re-checks a manifest: every output/part digest,
  the manifest's own self hash, and the chain link to a previous
  manifest. The audit half of chain-of-custody.

  Type fidelity is raw-extract conservative: integers/floats map to
  their Arrow types; DECIMAL/DECFLOAT and DATE/TIME/TIMESTAMP land as
  exact strings (no rounding, no timezone reinterpretation); BLOB as
  binary. Password comes from an env var (default
  `PULLPARQ_DB2_PASSWORD`), never the command line, and never enters
  the manifest.

  **Incremental extraction** (`-watermark-column COL`, then
  `-since-manifest prev.manifest.json` on the next run): the tool pins
  MAX(COL) *before* extracting, bounds the run at `COL <= max`, and
  records the watermark in the manifest; the next run reads it back as an
  exclusive lower bound. Rows arriving mid-run land in the next window —
  clean at-most-once window semantics per run, no tool-side state beyond
  the manifest. COL must be monotonic and non-NULL.

  **Parallel reads** (`-parallel N -partition-column COL`): Spark-JDBC-style
  numeric range partitioning. The tool queries MIN/MAX of COL, splits into
  N contiguous ranges, and runs N workers — each on its own connection,
  each writing `part-NNNNN.parquet` under `-out` (a directory in this
  mode). Rows with a NULL partition key are captured by part 0; the last
  range is inclusive. The manifest records every part's sha256, row count,
  and the exact partition query, plus a combined digest pinning the set.

  Caveat (inherent to parallel JDBC everywhere): N workers are N
  independent transactions — no single consistent snapshot. Extract from
  quiesced sources or partition on an immutable key when exactness
  matters.

  ```
  export PULLPARQ_DB2_PASSWORD=...
  pullparq sql -host db2.example.com -port 50000 -database LOCDB \
    -user extract -from-table SCHEMA.CUSTOMER -out customer.parquet \
    -prev-manifest previous.manifest.json
  ```

## Every run emits a manifest

`<output>.manifest.json` records: source identity, output file checksum
(sha256) and row count, the schema with a canonical fingerprint, run
timestamps, and a hash chain (`prev_manifest_sha256` -> `self_sha256`)
so a sequence of extracts is tamper-evident.

## Example

```
pullparq unload \
  -loadcard CUSTOMER.ctl \
  -data CUSTOMER.dat \
  -out customer.parquet \
  -code-page cp037 \
  -table CUSTOMER \
  -prev-manifest orders.parquet.manifest.json
```
