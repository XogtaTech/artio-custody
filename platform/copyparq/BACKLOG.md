# copyparq — Backlog

Honest state of the tool and the ordered work to take it toward production-grade
coverage. "Done" means validated (see `decode/`, `copybook/` tests + the
`examples/` end-to-end decode). Everything else is scoped, not built.

Complexity is a rough L/M/H relative to this codebase.

---

## STATUS (reconciled) — what is actually DONE vs remaining

Much of the detail below predates the build-out and is kept for design notes, but
the true state is:

**Done & tested:** zoned / packed(COMP-3, COMP-3U) / binary (COMP/COMP-4/COMP-5,
BE+LE COMP-9) / IEEE + IBM-HFP floats; P-scaling; null detection; SIGN
LEADING/TRAILING **and SIGN SEPARATE**; SYNCHRONIZED alignment; DB2 UNLOAD (LOAD card) + DECFLOAT (decimal64/128 DPD); larger-redefiner sizing; ODO (single,
multiple, nested/recursive); record_length_field/map; multisegment + segment IDs;
generate_record_id/bytes; keep_original; drop_group/value_fillers; nest_children
(LIST<STRUCT>/JSON); ASCII D/D2/T; gzip input; parallel `-shards`,
`-byte-range`, `-index-slice`, `-target-part-mb`; field_code_page;
strict_sign_overpunch; `on_field_error=null`; **`on_short=error|null|pad`**. Code
pages: cp037/500/1047/1140 + full Latin-1 national **cp273/277/278/280/284/285/
297/871** and euro **cp1141–cp1149** (incl. **cp1148**); DBCS decode engine
(SI/SO + PIC N/G) with `ucm2go.py` generator. Robustness: pre-alloc record-length
guard, ODO count clamp, parted fail-closed, 0750 dirs / 0640 files.

**Also done since:** report-editing PICTURE (`Z 0 , . / B * $ + - CR DB` — sized
correctly and decoded to a normalized numeric value); SYNCHRONIZED alignment;
copybook parser/layout fuzz test; DBCS + edited fields verified on the flat, nest
and multisegment writer paths (all share `appendScalarStrict`).

**Genuinely remaining (all optional / drop-in, no engine work left):**
- **DBCS per-language tables** and **non-Latin single-byte pages** (cp875 Greek,
  cp1025 Cyrillic, legacy cp275 Brazil) — deliberately generated via
  `tools/ucm2go.py` from the authoritative ICU `.ucm`, not hand-bundled, since
  non-Latin repertoires can't be checked by the Latin invariant gate. Exact
  one-line commands are in `tools/README.md`.
- **DBCS end-to-end conformance fixture** — engine is unit-tested; a full-language
  fixture needs a `ucm2go.py`-generated table dropped in.

The engine is feature-complete for the flat single- and double-byte EBCDIC world;
what's left is optional code-page table generation, self-serve via `tools/ucm2go.py`.

---

## 0. International EBCDIC code pages — HIGH PRIORITY (market)

**Why it's here and near the top:** non-US mainframe estates are where the OSS
adoption is. Non-US mainframes rarely run cp037 — they run the country/euro
variants. Broadening code-page coverage is a direct addressable-market lever, not
a nicety.

**Current state — the full Latin-1 national + euro family is DONE.** Built-in:
cp037 (US/Canada), cp1047 (Latin-1/Open Systems), cp1140 (US euro), and the
complete verified national set — **cp273 (Germany/Austria), cp277 (Denmark/
Norway), cp278 (Finland/Sweden), cp280 (Italy), cp284 (Spain/Latin America),
cp285 (UK/Ireland), cp297 (France), cp500 (International), cp871 (Iceland)** —
each with its euro refresh **cp1141–cp1149**. Every table was extracted from the
authoritative Compart IBMxxx reference, passed through a hard invariant gate
(letter/digit/space/punctuation alignment) that emits the Go literal, and built
via `buildFromPrintable` over the shared cp037 control block so the printable
range is fully overridden from source. Euro variants locate the ¤ sign per page
(0x5A for cp277/278, 0x9F for the rest) and swap in €. Remaining pages are still
registrable via `encoding.Register(name, table [256]rune)`.

**Wanted (single-byte, Latin script) — all DONE except non-Latin:**
- ~~**cp500** (International), **cp273** (Germany/Austria), **cp277** (DK/NO),
  **cp278** (FI/SE), **cp280** (Italy), **cp284** (Spain/LatAm), **cp285** (UK),
  **cp297** (France), **cp871** (Iceland)~~ — **DONE** (full tables, invariant-gated
  vs Compart, with tests).
- ~~**cp1141–cp1149** euro refreshes~~ — **DONE** (one located `withEuro` swap each).
- **cp875** (Greek), **cp1025** (Cyrillic) — still open (non-Latin, separate effort).
- ~~**cp1148** (International euro = cp500 + euro)~~ — **DONE** (withEuro256 over cp500, tested).
- **Portuguese / Brazil** — already covered: modern PT/BR mainframes use **cp037**
  (default) / **cp1140** (euro), both shipped. **cp275** (legacy "EBCDIC-BR",
  ICU `ibm-275_P100-1995`) is a small single-byte add; generate it via
  `tools/ucm2go.py --sbcs-only` from the ICU `.ucm` (not yet done — needs the
  `.ucm` pulled; do not hand-type).

**How to do it correctly (the important part), now proven with cp500:** derive
from x/text's authoritative cp037/cp1047 base and override only the differing
positions, each verified against an authoritative reference (Compart / Unicode
ICU `.ucm` / IBM CCSID). For pages with larger deltas, generate the full 256-entry
table. Do **not** hand-type or guess deltas — a single wrong glyph is
silent data corruption on a mainframe extract. Generate the tables from an
authoritative source (Unicode ICU `.ucm` / IBM CCSID mappings), commit them as
generated Go (`//go:generate`), and add a round-trip test per page. cp500 and the
euro variants can be expressed as a verified delta over cp037/1047, but the delta
itself must come from the mapping file, not from memory.

**Acceptance:** built-in `-codepage cp500|cp273|…`; generated tables with
provenance noted; a per-page fixture in the conformance harness; docs list them
as built-in. **Complexity: M** (mechanical once the table-generation is set up).

**DBCS (double-byte) East-Asian host pages — engine DONE, tables pending (H):**
Japanese (cp930/939), Korean (cp933), Simplified Chinese (cp935) and Traditional
Chinese (cp937) are mixed single-byte/double-byte host pages. The decode
machinery is now built and unit-tested (`encoding/dbcs.go`):
- SI/SO state machine (`DecodeMixed`) for DISPLAY fields that shift between the
  single-byte half and the double-byte half via SO 0x0E / SI 0x0F.
- Pure double-byte decode (`DecodeDouble`) for COBOL `PIC G` / `PIC N`
  `USAGE DISPLAY-1` fields (2 bytes/char, no framing).
- A `RegisterDBCS` registry pairing each page with its SBCS half (cp930→cp290
  Katakana, cp939→cp1027 Latin, etc.).
- Copybook support: `pic.go` parses `PIC N`/`PIC G`, `layout.go` sizes them at
  2 bytes/char (`CatDBCS`), and `canon.decodeScalar` routes them to the decoder
  (hex fallback when no DBCS page is active).
- `tools/ucm2go.py` generates the tables from the authoritative ICU `.ucm`
  files (`ibm-930/939/933/935/937`), with a truncation guard that refuses to
  emit a partial table.

- `tools/ucm2go.py` generates a complete page from a single authoritative ICU
  `.ucm` (the mixed `.ucm` carries both halves, so the SBCS half is emitted
  inline and registered automatically), with a truncation guard.
- **Wiring is done**: `convert`, `parted` and `canon` call `encoding.BuildDecoders`,
  detect `IsDBCS`, and thread the `MixedDecoder` through the writer (schema maps
  `PIC N/G` to a string column). A generated table file dropped into `encoding/`
  works via `-codepage cpNNN` with no switch edits.

**Policy decision (Raj):** we do **not** bundle the per-language character tables.
`ucm2go.py` is the supported path — anyone needing Japanese/Korean/Chinese (or
any other CCSID) generates the table from the ICU `.ucm` in one command; see
`tools/README.md`. **Remaining, optional:** DBCS support on the nest/multiseg
writer variants (flat path is wired), and a checked-in DBCS conformance fixture.

---

---

## 1. Variable-length records

The phrase covers several distinct problems. Only the physical framing is done.

### 1a. Physical framing — DONE
- Fixed (FB), RDW (V/VB), BDW (VB blocked) record splitting in `reader/`.
- Caveat: framing yields variable *payload sizes*, but the decoder still maps
  those payloads onto a **fixed** offset table. So a V-format file only works
  today if the logical layout is actually constant and only the framing varies.

### 1b. OCCURS DEPENDING ON (ODO) — NOT DONE — **highest priority, H**
The core of "variable length." `OCCURS 1 TO n DEPENDING ON COUNTER` means the
array length — and therefore the offset of every field after it, and the record
length itself — is read from a counter field *inside the same record*.

Design (parser already stores `DependingOn` on the node):
- Split the layout into a static prefix (fields before the first ODO, fixed
  offsets) and a dynamic tail (everything after, offsets computed per record).
- At decode time: read the counter → `actualOccurs` → `span = actualOccurs *
  elemLen` → accumulate to place subsequent fields; per-record length =
  staticPrefix + Σ(dynamic spans).
- Parquet needs no schema change: the field is already a LIST; only the
  per-record element count varies.
- Cross-check the computed length against the RDW length when framing provides
  it (free integrity check).
- Validation: bounds-check the counter against the copybook's `1 TO n` range.

### 1c. Multiple / nested ODO — NOT DONE — H
Several ODO clauses in one record (each shifts everything after it), and ODO
groups containing ODO. Falls out of a correct 1b if the dynamic walk is
recursive rather than single-shot, but worth its own test matrix.

### 1d. Short-record tolerance — DONE
`on_short` = `error` (default) | `null` (null the missing tail) | `pad` (zero-pad
to layout width) — set via `-O on_short=...`, honored in both the writer and canon
paths at the field bounds check.

---

## 2. Multisegment / multi-record-type files — NOT DONE — H
One file, several record layouts selected by a discriminator field (root
REDEFINES chosen by a type code). Multisegment support. Needs: segment
definitions (discriminator field + value → which 01/REDEFINES branch), and a
Parquet output strategy (one file per segment, or a union/tagged schema).

## 3. REDEFINES — larger redefiner — NOT DONE — M
Current REDEFINES handles overlap where the redefining item fits the original.
When the redefiner is *larger*, record length is undersized. Fix: size a
REDEFINES group by the max span across all alternatives.

---

## 4. Numeric / encoding edge cases
- **IBM hexadecimal floating point** for COMP-1/COMP-2 — NOT DONE — M. Legacy
  z/OS HFP vs. modern IEEE-754. Add `-float-format ieee|hfp`.
- ~~**Report-editing PICTURE**~~ — **DONE**. Edited masks are sized by character
  position and decoded to a normalized numeric string (strips $ , * B / spaces;
  resolves +/-/CR/DB/parentheses to a leading sign; keeps the decimal point).
- ~~**SIGN LEADING / SEPARATE**~~ — **DONE**. DecodeZonedSeparate handles the
  explicit +/- byte (EBCDIC 0x4E/0x60), leading or trailing; wired in canon +
  writer with a unit test.
- ~~**SYNCHRONIZED alignment / slack bytes**~~ — **DONE**. Intra-record slack aligns
  synchronized COMP/COMP-1/COMP-2 items on their natural boundary (2/4/8) measured
  from the record start; OCCURS groups get inter-occurrence slack. Group-level SYNC
  propagates to subordinate items. Inert unless SYNC is present. (LEFT/RIGHT accepted
  but not distinguished — start-alignment only.)
- **Additional code pages** — L. cp037/500/1047 today; add cp273 (German),
  cp277 (Nordic), cp297 (French), etc. as `x/text` provides them.

---

## 5. Robustness & release story
- **Golden-file conformance harness** — NOT DONE — M. Byte-identical Parquet
  output vs. an external engine's reference across a fixture corpus. This is the
  defensible test story for the open-core launch; worth doing before 1b so ODO
  lands against a reference.
- **Corrupt-record handling** — L. `-on-error skip|halt` with a reject sidecar.
- **Streaming / partitioned output** — M. Row-group tuning and multi-file
  output for very large datasets.
- ~~**Copybook fuzzing**~~ — **DONE**. `FuzzParse` fuzzes parser + layout for panics (copybook/fuzz_test.go).

---

## Large-file processing (intra-machine parallelism) — NOT DONE — M

Not distributed cluster parsing (that's a non-goal). This is using all cores on
one box and, optionally, running the binary N times across machines with no
framework. Current build is single-threaded, single output file.

**Output model:** write a *directory* of `part-00000.parquet …` instead of one
file. That's exactly what Databricks/Trino/Spark expect to read, and it removes
writer contention — each worker owns its own part-file, no shared Parquet state.

**Fixed-length files — easy, near-linear, no index.**
Record boundaries are deterministic (`offset = N × recLen`). Split the file into
K byte ranges aligned to `recLen`, hand each range to a worker goroutine, each
decodes and writes its own part-file. Scales with cores until I/O saturates.

**Variable-length files (RDW / BDW / ODO) — needs a one-pass offset index.**
You can't locate record M without walking prior records, so:
1. Sequential index pass: read each record's length (RDW/BDW length field, or
   compute the ODO length) and record its start offset, skipping the payload.
   Cheap and I/O-bound — no decoding.
2. Partition the offset list across workers; each seeks and decodes its slice to
   its own part-file.
This is the `enable_indexes` / `input_split_*` idea scoped to one process,
not a Spark job.

**Horizontal without a framework (optional):** expose a `-byte-range a:b` (fixed)
or `-index-slice i/n` (variable) flag so N independent `copyparq` invocations —
K8s jobs, a shell loop, any orchestrator — each own a shard. Distribution
without distribution machinery.

**Bounds:** memory stays bounded (streaming per worker, batch-sized). For large
extract sizes on a many-core box with NVMe / parallel object reads, this should
remove any need for a cluster.

Priority: the fixed-length path is a cheap, high-value win and can land before
the variable-length index (which is naturally built alongside ODO, since both
need per-record length computation).

## Non-goals (deliberately not building)
copyparq writes Parquet for a downstream engine; it is not a Spark DataFrame
source. So these features are out of scope by design, not backlog:
- Distributed sparse-index / preferred-location parallel parsing.
- Spark DataFrame source and streaming.
- In-process multicore is optional perf only, not parity.

## Suggested order (ingestion relevance)
1. **Golden-file conformance harness (5)** — reference to land everything against.
2. **OCCURS DEPENDING ON (1b)** — headline variable-length capability.
3. **Multisegment / record_length_map (2)** — multi-record-type extracts;
   pairs with the "output shape" decision below.
4. **Improved null detection** — absent field → null, not 0 (numeric correctness).
5. **Larger-redefiner sizing (3)** + multiple/nested ODO (1c) + short-record (1d).
6. **Prod hardening** — `_corrupt_fields` capture, header/footer byte-skip
   offsets, gzip input, field-by-field layout report.
7. **Money-field correctness** — `P` scaling positions, SIGN LEADING/SEPARATE
   conformance cases.
8. **Coverage tail as encountered** — extra code pages, COMP-3U, PIC N, IBM HFP,
   ASCII (D/D2/T). COMP-5 deprioritized (correct for z-sourced files today).

## Open decisions (product owner)
- Multisegment output: one tagged Parquet (fields nulled per segment) vs one
  Parquet **per record type**.
- Null-detection default: `null` (recommended) vs decoded `0`/empty — flag either way.
- Numeric mapping: int32/int64 (compact) vs strict `decimal(n)` (schema-stable
  across files, avoids Delta merge drift).
