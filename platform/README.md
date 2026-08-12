# xogtatech data platform

All-Go, no-JVM lakehouse ingestion: extract anywhere, transfer to any cloud,
and ingest to Iceberg. Raaga schedules single-run `parq` contracts and receives
transport-neutral governance evidence without requiring on-prem endpoints to
be exposed to the cloud.

## Tools

| Tool | Role | Status |
|---|---|---|
| gomainframe | Published Apache-2.0 Go module for copybooks, EBCDIC, mainframe numeric formats, framing, and DB2 LOAD cards | Consumed as `github.com/XogtaTech/gomainframe` v0.1.1 |
| copyparq | gomainframe records → Arrow/Parquet (pure Go, AIX) | Built and conformance-tested |
| pullparq | Extraction: `unload` (mainframe files), `sql` (PG/MySQL/MSSQL/Oracle/Sybase pure-Go; DB2 `-tags db2sql`; any ODBC `-tags odbcsql`), `snapshot` (PG COPY binary, MSSQL CETAS), `verify` — parallel, watermark incremental, manifests | Code complete; tests included |
| cloudcopy | Any-cloud transfer: azcopy / rclone / native SDK backends (native = the only backend on AIX; `make dist-aix-ppc64`) | Code complete incl. native backend |
| pushparq | Iceberg read/write: `append` (zero-rewrite AddFiles), atomic `upsert` (copy-on-write); v0.6.0 RowDelta APIs available for a future merge-on-read strategy | Code complete; iceberg-go seams isolated in internal/ice/ice.go |
| parq | Single-run contracts, drift/DQ, Raaga governance bundles, and OpenLineage 2.0.2 run events | Code complete; requested isolation flows tested |

## Build order (dev machine; the build container had no Go toolchain)

    cd pullparq  && go mod tidy && go build ./cmd/pullparq && go test ./...
                    # variants: -tags db2sql (IBM clidriver), -tags odbcsql
    cd cloudcopy && go mod tidy && go build ./cmd/cloudcopy
    cd pushparq  && go mod tidy && go build ./cmd/pushparq   # seam list below
    cd parq      && go mod tidy && go build ./cmd/parq && go test ./...

pullparq's go.mod `replace` points at ../copyparq (sibling in this layout).

## First-compile watchlist (the honest write-blind seam list)

1. pushparq internal/ice/ice.go — ALL iceberg-go calls, each marked
   `// SEAM:` with its likely alternative (catalog.Load shape,
   Scan().PlanFiles, FileIO accessors, txn.Commit). AddFiles /
   ReplaceDataFiles signatures came from the v0.6 commit stream.
2. pushparq internal/ingest — compute.FilterTable (arrow-go kernel).
3. cloudcopy native backend — azblob UploadFileOptions field shapes,
   aws-sdk-go-v2 BaseEndpoint / UsePathStyle.
4. pullparq — driver-name strings: pgx "pgx", go-ora "oracle",
   thda/tds "tds"; pgx CopyTo plumbing in cmd/pullparq/snapshot.go.
5. All go.mod version pins are tidy-corrected; go.sum regenerates.

## Tests

- Go: `go test ./...` in pullparq, pushparq, parq — healthcare fixtures,
  golden fingerprints pinning cross-implementation parity.
- tests/xogtatech_flow_tests.py — 27-test framework-flow suite
  (executed in the build container: 27/27).
- tests/liverun_driver.py — LIVE end-to-end execution: populate a real
  DB, scaffold, run all flows (parallel extract with exact coverage,
  watermark incremental to the row, CoW upsert with row-exact verify,
  SCD2 with reconciling version math, DQ pre-commit abort, drift
  failure on live DDL, digest-chain sweep). Container-run artifacts:
  tests/liverun-artifacts/.

## Pending build work (designed, not yet coded)

pushparq: scd2 mode, batch-DQ pre-commit, `append -local`; cloudcopy:
`-input-manifest` chain link; `-json` output modes; `parq run -step`;
`parq provision`; the standalone one-time backfill tool; copyparq
roadmap items (IXF, FastExport/TPT, DB2-path sharding).
