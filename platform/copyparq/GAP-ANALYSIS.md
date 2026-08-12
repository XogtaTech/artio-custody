# copyparq — Capability & Scope

> **Current feature status lives in `BACKLOG.md` (reconciled header).** Some ❌/⚠️
> entries below predate the build-out and are now done; this doc is kept for the
> scope/non-goals discussion.

copyparq is a single-process Go tool that writes Parquet directly. This lists
capability areas, what remains, and where copyparq deliberately draws its scope.

Legend: ✅ have · ⚠️ partial · ❌ missing

---

## 1. Architecture & scale — mostly NON-GOALS for copyparq

Spark-based readers' scale machinery exists to parallelize variable-length parsing across a
Spark cluster and hand back a DataFrame for in-cluster compute. copyparq's model
is a compiled single binary that writes Parquet and lets the downstream engine
(Databricks/Trino/etc.) do the compute. So most of this section is a deliberate
non-goal, not a gap.

| Capability | copyparq | Verdict |
|---|---|---|
| Distributed sparse index + preferred-location parallel parsing | ❌ | **Non-goal.** Solves a cluster-materialization problem we don't have. |
| Spark DataFrame source / streaming | ❌ | **Non-goal by design.** Parquet is the product; see §7. |
| In-process multicore decode | ❌ | **Optional perf, not parity.** Cheap later via offset-sharded goroutines if decode becomes CPU-bound; not prioritized. |
| Compressed input (gzip/bzip2) | ❌ | **Keep — reclassified.** Extracts land compressed in ADLS/S3; ~one reader wrapper in Go. Low effort, real value. |

## 2. Record framing / variable length

| Capability | copyparq | Note |
|---|---|---|
| Fixed (F/FB) | ✅ | |
| RDW (V) | ⚠️ | Framing works; **big-endian only**, no `rdw_adjustment` / endianness option. |
| BDW (VB / VBVR) | ⚠️ | Framing works; no `is_bdw_big_endian` / `bdw_adjustment`. |
| OCCURS DEPENDING ON true variable size | ✅ | `variable_size_occurs`; ODO length resolved from the counter (single/multiple/nested). |
| Record length from a data field (`record_length_field`) | ❌ | Length read from a field in the record. |
| Record length **map** (`record_length_map`, e.g. `{"A":4,"B":7}`) | ❌ | Discriminator value → length. |
| Record length **expression** | ❌ | Computed length from one or more fields. |
| Pluggable custom record extractor | ❌ | `record_extractor` = a byte-slice iterator for non-standard framing/headers/footers. A Go `RecordExtractor` interface is the clean analog. |
| ASCII text formats (D / D2 / T, line-ending split, custom EOL) | ❌ | copyparq is EBCDIC-binary only. |
| Header/footer skip (`file_start_offset`, `file_end_offset`, `record_start_offset`, `record_end_offset`) | ❌ | Common for files with control headers/trailers. |
| Minimum-record-length / short-record tolerance | ❌ | (Backlog 1d.) |

## 3. Copybook structure

| Capability | copyparq | Note |
|---|---|---|
| Groups → nested struct | ✅ | |
| OCCURS (fixed) → list | ✅ | |
| REDEFINES (redefiner ≤ original) | ✅ | |
| REDEFINES where redefiner is larger | ✅ | record extends to cover the biggest alternative |
| Multisegment / multi-record-type (`segment_field`, `segment_id_levelN`, segment→redefine filtering) | ✅ | Discriminator + REDEFINES layout selection + segment IDs. |
| Hierarchical parent-child reconstruction + generated segment/record IDs | ✅ | Tree structure rebuilt from flat segments. |
| `collapse_root` vs `keep_original` retention | ⚠️ | copyparq implicitly collapses the 01; no option to keep it. |
| FILLER handling (drop group/value fillers, `filler_naming_policy`) | ❌ | copyparq keeps all fields, no FILLER special-casing. |
| Non-terminals (retain a GROUP as raw string alongside its parsed children) | ❌ | |
| Multi-copybook per file | ❌ | |
| Full field-by-field layout report | ⚠️ | Only `-reclen-only`; a full field-position report is a possible add. |

## 4. Types & numerics

| Capability | copyparq | Note |
|---|---|---|
| DISPLAY zoned (signed, overpunch) | ✅ | |
| COMP / COMP-4 binary | ✅ | Big-endian two's complement. |
| COMP-5 native binary | ✅ (for z) | On z/Architecture identical to COMP-4 (big-endian), so already correct. Difference is full-range semantics; only matters for non-z sources / range validation. Not urgent. |
| COMP-3 packed | ✅ | |
| COMP-3U unsigned packed | ✅ | Unsigned packed-decimal variant. |
| COMP-1 / COMP-2 float | ⚠️ | IEEE-754 only; no IBM hex floating point. (Backlog 4.) |
| Implied decimal `V`, scale, `P` scaling positions | ⚠️ | `V` + scale done; `P` positional scaling not yet. |
| SIGN LEADING / SEPARATE | ⚠️ | Parsed/handled for zoned; needs its own conformance case. |
| National `PIC N` / `PIC G` (DBCS) | ⚠️ | Parsed and sized (2 bytes/char); decode engine (SI/SO + pure double-byte) built and unit-tested. Needs per-language ICU-generated tables + convert wiring to be end-to-end. |
| Type-mapping toggles (`strict_integral_precision`, `display_pic_always_string`, PIC X COMP → hex) | ❌ | copyparq has a fixed mapping. |
| Improved null detection (all-low-values / spaces → null) | ❌ | copyparq decodes to 0 / empty instead of null. |

## 5. Encoding

| Capability | copyparq | Note |
|---|---|---|
| Core EBCDIC code pages | ✅ | cp037, cp273, cp277, cp278, cp280, cp284, cp285, cp297, cp500, cp871, cp1047, cp1140–cp1149 built in — the full Latin-1 national + euro family (US, German, Danish/Norwegian, Finnish/Swedish, Italian, Spanish, UK, French, Icelandic, International). Verified against Compart via an invariant gate. Double-byte Japanese/Korean/Chinese (cp930/939/875…) still open. Others via Register. |
| Custom code page / translation table | ❌ | |
| Per-field code page override (`field_code_page`) | ❌ | |
| ASCII / improved EBCDIC→ASCII | ❌ | |

## 6. Robustness & ops

| Capability | copyparq | Note |
|---|---|---|
| `_corrupt_fields` / `_corrupt_records` (retain raw bytes of undecodable fields) | ❌ | copyparq errors out instead. High-value for prod ingestion. |
| Debug columns (raw hex/binary alongside decoded) | ❌ | |
| Corrupt-record skip/halt policy | ❌ | (Backlog.) |

---

## 7. Where copyparq deliberately differs (not a gap)

- **No JVM / no Spark.** A single static Go binary that reads EBCDIC → writes
  Parquet. A Spark COBOL source's value is *inside* a cluster; copyparq's is as a
  drop-in CLI / library in a Go pipeline, container sidecar, or lambda-style
  job. These are different deployment niches.
- **Parquet is the product, not a DataFrame.** Spark sources hand you a DataFrame you
  then write; copyparq's output *is* the Parquet file, with Arrow batching and
  codec control built in.
- **Clean-room, permissive, embeddable core.** The `copybook`/`decode` packages
  have zero heavy deps and are reusable outside this tool.

## Re-triage for a direct-to-Parquet Go tool

With the Spark/DataFrame non-goals removed (§1), the relevant gaps re-rank by
what a real-world EBCDIC extract actually hits:

**Tier 1 — real files break without these**
1. OCCURS DEPENDING ON true sizing.
2. Multisegment / multi-record-type: `record_length_map` + segment→redefine
   selection (common in loan/account extracts).
3. Larger-redefiner sizing (latent correctness bug).
4. Improved null detection — absent low-values field decoded as `0` is *wrong*
   in numeric data (a null field ≠ 0; poisons downstream aggregates).

**Tier 2 — cheap, high prod value**
5. `_corrupt_fields` capture (quarantine, don't abort the job).
6. Header/footer byte-skip offsets.
7. `P` scaling positions + SIGN LEADING/SEPARATE hardening (money correctness).
8. Field-by-field layout report.
9. gzip input.

**Tier 3 — do when a real file demands it**
Extra code pages + per-field code page, COMP-3U, national `PIC N`, IBM hex
floats, ASCII (D/D2/T) formats. COMP-5 is **not** urgent: on z/Architecture it
decodes identically to COMP-4; its only real difference is full-binary-range
semantics (matters for non-z sources / range validation).

## Open design decisions (need product owner sign-off)

- **Multisegment output shape** — one tagged Parquet with all segments' fields
  (nulled where N/A) vs one Parquet *per record type*. Downstream usually
  prefers per-type.
- **Null-detection default** — absent field → `null` (recommended, correctness)
  vs decoded `0`/empty. Make it a flag either way.
- **Numeric mapping default** — small numerics → int32/int64 (current, compact)
  vs strict `decimal(n)` everywhere (schema-stable across files; avoids Delta
  merge drift when file A fits int and file B needs decimal).

The conformance harness (Backlog 5) still lands first so each item is built
against any external engine's reference output.
