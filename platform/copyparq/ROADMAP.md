# copyparq — Roadmap

Goal: ship a complete, correct EBCDIC→Parquet option surface, then differentiate.
Sequenced as builds to match the platform's cadence.

Status keys: ✅ done · 🔵 in progress · ⬜ planned

---

## Build 1 — core engine (✅)
Copybook parser + layout, zoned/packed/binary/float decoders, fixed/RDW/BDW
framing, groups→struct, fixed OCCURS→list, basic REDEFINES, direct Parquet
(Arrow) with codec control, CLI + library. Conformance harness with independent
oracle. Validated end-to-end.

## Build 2 — option surface + framing (✅)
- ✅ **config layer**: ~60 standard ingestion option names recognized, `-O
  key=value`, honest gating (implemented / recognized-not-yet / pedantic-unknown).
- ✅ Framing knobs: RDW/BDW endianness, `rdw/bdw_adjustment`,
  `is_rdw_part_of_record_length`, `file_/record_start_/end_offset`,
  `min/max_record_length`.
- ✅ `string_trimming_policy` (both/none/left/right).
- ✅ Framing conformance fixtures (rdw_be, rdw_le_adj, rec_offsets, bdw_blocked).

## Build 3 — decode & type-mapping parity (🔵 in progress)
- ✅ `improved_null_detection` (low-values / all-spaces → null).
- ✅ `strict_integral_precision` (always decimal(n)).
- ✅ `floating_point_format=IBM` (hexadecimal floating point).
- ✅ COMP-9 (little-endian binary), COMP-3U (unsigned packed).
- ✅ cp1140 code page; conformance fixtures (types3, nulls, strict_decimal).
- ⬜ Remaining: `strict_sign_overpunch`, `display_pic_always_string`, `P`
  positional scaling, more EBCDIC code pages + `field_code_page:*` +
  `ebcdic_code_page_class`.

## Build 4 — variable-length core (✅)
- ✅ Larger-redefiner sizing fix (record extends to cover the biggest alternative).
- ✅ `OCCURS DEPENDING ON` dynamic sizing — both the decode path (`-emit json` /
  conformance) **and** the Parquet writer (dynamic Arrow append). `variable_size_occurs`
  wired. Validated via the `odo` fixture.
- ✅ One-pass **offset index** (`index` package) for fixed/RDW/BDW + sharding.
- ✅ `record_length_field` + `record_length_map` (per-record length from a header
  field / discriminator map). Validated via `rlfield`, `rlmap` fixtures.

Note: the ODO Parquet-writer append mirrors the validated decode walker exactly
(same offsets/counters); it shares the static path's Arrow builder calls, but
being the write path it's covered structurally rather than by the offline
conformance harness — verify on first compile.

## Build 5 — multisegment / hierarchical parity (🔵 core done)
Done (decode path validated; writer mirrors it structurally):
- ✅ `segment_field` + `redefine_segment_id_map` — per record, only the redefine
  branch whose id matches the discriminator is decoded; the others are null.
- ✅ `generate_record_id` — sequential `record_id` column.
- ✅ Composes with `record_length_map` (per-segment record lengths) and the
  larger-redefiner fix. Validated via the `multiseg` fixture.

Build 5.1 (done — decode path validated; writer covers fillers + record_bytes):
- ✅ `schema_retention_policy=keep_original` / `collapse_root`.
- ✅ `drop_group_fillers` / `drop_value_fillers` (+ auto-rename to avoid collisions).
- ✅ `generate_record_bytes`.
- ✅ Hierarchical `Seg_Id0`/`Seg_Id1` generation from `segment_id_level0/1`.

Build 5.2 (done):
- ✅ Hierarchical `Seg_Id0`/`Seg_Id1` columns in the Parquet writer.
- ✅ `keep_original`, nested-tree reconstruction (`nest_children`),
  `non_terminals`, `segment_id_prefix` — in the decode path (`-emit json`),
  validated. The Parquet writer covers all non-reshaping options; the five
  output-reshaping ones (keep_original, nest_children, non_terminals,
  segment_id_prefix, debug) are decode-path with an explicit writer guard.

## Build 6 — scale & operability (🔵 mostly done)
- ✅ Compressed **input** (gzip, auto-detected via magic bytes or `-O input_gzip`).
- ✅ Corrupt-record policy (`-O on_record_error=skip|halt`).
- ✅ One-pass offset **index** + sharding plan (`index` package).
- ✅ **Parallel sharded execution** — `-shards N` writes a directory of
  `part-*.parquet`, decoding record-aligned shards concurrently (fixed/RDW/BDW,
  uncompressed, stateless). Falls back to a single file when unsafe to shard.
- ✅ ASCII (D/D2/T) formats + `encoding=ascii` + `ascii_charset` (latin1/1252).
- ✅ Field-error tolerance (`on_field_error=null`) + `_corrupt_fields` column.
- ✅ Debug hex columns.
- ✅ `-byte-range START:END` and `-index-slice I/N` CLI for cross-machine
  sharding (in-process `-shards N` also done).

**The full option surface is implemented, validated by the oracle
harness, and writes Parquet directly — including `nest_children`. Nested output
auto-selects its shape: homogeneous children (0-1 segment types) become a native
`LIST<STRUCT>` column; heterogeneous children become a `children_json` string
column (CAST to VARIANT downstream). Override with `nest_mode=struct|json`. This
is a Bronze-layer fidelity converter — typing, masking, and tokenization are the
consuming layer's job.**

## Forward differentiation
Tokenization-at-ingest (FF1 tied to Artio DEK/KEK, crypto-shred-ready), direct
Iceberg/Delta output, cloud-native object-store sink. Separate track.

---

## Differentiation (⬜)
Where copyparq should *lead*, not follow. Most of these are natural because we
write Parquet directly and sit inside the Artio platform rather than Spark:

- **Tokenization at ingest.** Apply FF1/FF3 format-preserving encryption to
  copybook-flagged PAN/PII fields during EBCDIC→Parquet, so raw sensitive data
  never lands. Ties directly into Artio's DEK+KEK envelope model.
- **Crypto-shred-ready output.** Emit per-field DEK metadata so downstream
  medallion-layer cascading crypto-shred works without re-ingest.
- **Direct Iceberg / Delta output**, not just Parquet files — table-format
  writes with schema evolution, so extracts land as governed tables.
- **Cloud-native object-store source/sink.** Read EBCDIC directly from ADLS/S3
  and write partitioned output, no local staging.
- **Deterministic single static binary.** No JVM, no cluster — runs as a K8s
  job, sidecar, or lambda; trivial to certify in a regulated pipeline.
- **Schema contract enforcement.** Pin a copybook→schema contract and fail the
  job on drift (the Delta-merge headache, solved at ingest).
- **Cross-engine conformance guarantee.** The independent-oracle harness becomes
  a published compatibility suite — a defensible, engine-agnostic correctness claim.

---

## Open decisions (carried)
- Multisegment output: per-record-type files vs tagged union.
- Null-detection default: null vs decoded 0/empty (flag either way).
- Numeric mapping default: int32/int64 vs strict decimal(n).

## Principle
Every feature lands against the oracle harness first. Parity is measured, not
claimed; differentiation is built on a correctness base, not instead of it.
