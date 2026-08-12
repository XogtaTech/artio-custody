# copyparq — Architecture & Design Decisions

**Component:** copyparq — EBCDIC mainframe files → Apache Parquet
**Umbrella:** Artio Ingest (xogtatech)
**Module:** `github.com/xogtatech/copyparq`
**License:** Apache-2.0
**Status:** Full option-surface coverage in the decode path; Parquet writer covers all options.

---

## 1. Purpose & Context

copyparq converts fixed- and variable-length mainframe data files — described by
COBOL copybooks — into Apache Parquet. It is a **Bronze-layer format converter**:
its single responsibility is to land mainframe bytes as faithful, typed Parquet
so downstream layers can do everything else.

It is an independent, pure-Go implementation, written clean-room from the
COBOL/EBCDIC specifications. The motivation for a native tool:

- **No JVM, no Spark.** copyparq is a single static Go binary. It runs on an edge
  node, in a container, or as a step in a pipeline without a cluster.
- **Compiled and fast, streaming, low-memory.** No DataFrame engine; the heavy
  compute belongs downstream.
- **Portable output.** Plain Parquet readable by Spark, Databricks, Trino,
  DuckDB, Iceberg/Delta — no vendor connector required.

copyparq is the ingestion front-end for the Artio data platform. Tokenization,
masking, medallion transformations, and crypto-shred are **explicitly out of
scope** here (see §7 and ADR-8) — they are the consuming layer's job.

---

## 2. Goals & Non-Goals

### Goals
- Faithful decode of DISPLAY (zoned), COMP-3 (packed), COMP/COMP-4/COMP-5
  (binary, big- and little-endian), COMP-1/COMP-2 (IEEE and IBM hex float),
  including sign handling, implied decimals, and `P` scaling.
- Full COBOL structural support: groups, `OCCURS`, `OCCURS DEPENDING ON`,
  `REDEFINES`, multisegment records, hierarchical parent/child.
- Standard ingestion option-name compatibility (drop-in familiarity for migrators).
- Correct, typed Parquet output; approximate but predictable file sizing.
- Intra-machine parallelism for large files.
- An independent, engine-neutral correctness oracle.

### Non-Goals
- **Distributed cluster parsing.** copyparq is not a Spark replacement. It
  parallelizes *within a machine* (goroutines) and *across machines* via
  stateless byte-range slicing, but it does not own a scheduler or shuffle. The
  downstream engine does distributed compute on the Parquet output.
- **Governance / security transforms.** No masking, tokenization, or shredding.
- **Query/analytics.** copyparq writes files; it does not read or serve them.

---

## 3. High-Level Architecture

```
 copybook (.cpy) ──► copybook.Parse ──► copybook.Layout ──► ResolveFillers
                          (AST)          (offsets/spans)     (rename/drop)
                                                │
 data file (.dat[.gz]) ──► reader (framing) ──► raw record bytes
                                                │
                          ┌─────────────────────┴─────────────────────┐
                          ▼                                            ▼
                   canon (arrow-free)                          parquetw (Arrow)
              decode → []map[string]any                    decode → Arrow builders
                          │                                            │
                   -emit json  ◄── the VALIDATED path            Parquet file(s)
                   conformance oracle                          (single / sharded / parted)
```

Two decode surfaces share the **same field-level primitives** (`decode` package)
but produce different outputs:

1. **`canon`** — an Arrow-free canonical projection to `[]map[string]any`. This is
   the path exercised by the conformance oracle and by `-emit json`. It is the
   **source of truth for correctness** (ADR-2).
2. **`parquetw`** — appends decoded values directly into Arrow builders and writes
   Parquet. It mirrors `canon` structurally and reuses its per-record decode for
   the one place values-as-data are needed (heterogeneous nested children).

### Pipeline stages
- **copybook** — parse PICTURE/USAGE/OCCURS/REDEFINES into an AST; compute byte
  offsets, element lengths, and spans; resolve FILLER naming/dropping.
- **reader** — deblock the byte stream into records by framing: Fixed (FB),
  Variable (RDW), Variable-Blocked (BDW), record-length-field, and ASCII text
  (newline-delimited). Handles offsets, min/max lengths, gzip input.
- **encoding** — EBCDIC→UTF-8 code-page decoding (cp037, cp500, cp1047, cp1140; others via Register; custom
  registrable pages, ASCII/latin1/windows-1252 passthrough for text files).
- **decode** — the numeric/byte primitives (zoned, packed, binary, floats, null
  detection). Pure stdlib + `math/big`.
- **canon / parquetw** — record assembly into maps or Arrow.
- **index / shard / parted** — offset indexing, parallel and size-bounded output.
- **config** — option parsing (standard ingestion option names).
- **conformance** — the oracle harness.

---

## 4. Package Map

| Package | Responsibility |
|---|---|
| `copybook` | AST, PICTURE parsing (incl. `P` scaling), layout/offsets, larger-redefiner sizing, FILLER resolution, ODO detection |
| `decode` | Field primitives: zoned (+strict overpunch), packed (+unsigned), binary (BE/LE), IEEE & IBM-HFP float, null detection |
| `encoding` | Code-page decoders; custom page registration; ASCII/latin1/1252 |
| `reader` | Record framing/deblocking; RDW/BDW; record-length-field; ASCII lines; gzip |
| `canon` | Arrow-free canonical decode → maps; ODO dynamic walk; multiseg selection; hierarchy; the validated path |
| `parquetw` | Arrow schema build + record builders; ODO/multiseg/nesting/extra-column writers; part byte-counting |
| `index` | One-pass record-offset index (fixed/RDW/BDW) + shard planning |
| `convert` | Orchestration: single-file, sharded, byte-range/index-slice, size-parted; gzip; corrupt-record policy |
| `config` | Standard ingestion option names → typed config; honest gating of recognized-but-unimplemented |
| `conformance` | Oracle harness: fixtures + deep-equal validation |
| `cmd/copyparq` | CLI |

---

## 5. Component Detail

### 5.1 copybook
- **AST** (`Node`) carries level, name, redefines target, occurs (+depending-on),
  parsed PICTURE, usage, sign attributes, byte layout (offset/elemlen/span), and
  output flags (drop).
- **PICTURE** parsing handles digits, sign, implied decimal (`V`), and the two
  `P` scaling cases (leading `P` → fractional scale; trailing `P` → integer
  scale-up).
- **Layout** assigns absolute/relative offsets. `REDEFINES` reuses the target's
  offset; the record is extended to cover the **largest** alternative (a correctness
  detail some engines get wrong — ADR).
- **ResolveFillers** renames multiple FILLERs to `FILLER_1..N` (avoiding column
  collisions) or drops them (`drop_group_fillers`/`drop_value_fillers`).

### 5.2 decode
Pure functions over `[]byte` returning `*big.Int` or `float64`. Every primitive
was validated against an independent Python reference before transcription
(§8). `big.Int` is used so 18–38 digit COBOL decimals never overflow.

### 5.3 reader
A `Config`-driven deblocker. Beyond the standard framings it supports a
**length resolver** (`record_length_field` / `record_length_map`): the reader
reads a header prefix, calls a resolver (built by the `lenfield` helper from the
copybook) to learn the record length, then reads the remainder. This composes
with multisegment files whose segments have different lengths.

### 5.4 canon (the validated path)
Decodes each record to a nested `map[string]any` with numerics normalized exactly
as the oracle expresses them (scaled values as fixed-scale decimal **strings**,
integers as `int64`, wider-than-int64 as strings). It implements the full option
surface: ODO dynamic sizing, multiseg redefine selection, hierarchical Seg_Id
generation, nested reconstruction, keep_original, debug, non_terminals,
field-error tolerance, and `_corrupt_fields` capture. Because it has no Arrow
dependency, the entire correctness suite runs without the Parquet stack.

### 5.5 parquetw (the Parquet path)
Builds an Arrow schema from the copybook and appends decoded values into typed
builders. Notable mechanics:
- **ODO** — a dynamic per-record append that resolves the counter and shifts
  subsequent field offsets; `LIST` builders handle variable list length natively.
- **Multisegment** — reads the discriminator, populates only the matching
  redefine branch, nulls the others.
- **Extra columns** — debug hex, non-terminal raw strings, typed Seg_Id columns,
  `record_id`, `record_bytes`, appended in a fixed schema order.
- **Nesting** — see ADR-7.
- **Part sizing** — a `countWriter` wraps the output for approximate on-disk byte
  accounting (ADR-10).

### 5.6 index / convert scaling
`index.Build` produces record-start offsets in one pass; `index.Shards` splits
them into contiguous ranges. `convert` exposes: single-file; in-process
`-shards N` (goroutines, one part-file each); external `-byte-range` and
`-index-slice I/N`; and size-bounded `-target-part-mb`.

---

## 6. Data Model & Output Shapes

A record decodes against **one** copybook. In multisegment files the active
`REDEFINES` branch is selected per record by a discriminator; non-active branches
are null. Three output shapes are available, chosen by intent:

- **Flat** (default) — one Parquet row per record; the natural Bronze shape.
- **Flat + Seg_Id** — hierarchical join keys (`seg_id0` groups roots, `seg_id1`
  per child) so hierarchies are reconstructable downstream via join/explode.
  This is the writer's default hierarchy representation.
- **Nested** — one row per root with children collected. Homogeneous children →
  native `LIST<STRUCT>`; heterogeneous → a `children_json` string column
  (ADR-7).

---

## 7. Fidelity & the Governance Boundary

copyparq's mandate is **lossless, typed landing** — not query-optimal shaping and
not policy enforcement. Two consequences:

- The **raw record bytes** can always be preserved (`generate_record_bytes`), so
  no fidelity is lost even where a chosen output shape is imperfect.
- **Masking, tokenization (FF1/DEK-KEK), and crypto-shred are downstream
  concerns** (Artio Silver/Gold). Pulling field-level governance into the
  converter would couple a format tool to policy it should not own, and would
  fragment where sensitive-field logic lives. copyparq stays governance-agnostic
  (ADR-8).

---

## 8. Testing & Validation Strategy

Correctness rests on an **independent oracle**, not on matching any other engine:

- A deterministic Python generator emits EBCDIC fixtures *and* an expected-value
  oracle computed independently of the Go code.
- The `conformance` harness decodes each fixture via `canon` and asserts
  **semantic value-equality** (numbers compared as decimals, text trimmed) — not
  byte-identical Parquet, which is impossible across writer implementations and
  not the point.
- Every error-prone primitive (zoned/packed/binary/floats/ODO/redefiner/scaling)
  was first validated in a Python reference, then transcribed to Go.

This is why `canon` is the source of truth (ADR-2): the validated suite runs with
no Arrow dependency, and the Parquet writer is held to mirror it.

---

## 9. Decision Records (ADR)

Each: **Context → Decision → Consequences.**

### ADR-1 — Clean-room Go, no JVM
**Context.** Spark/JVM COBOL readers require a cluster; ingestion should run anywhere.
**Decision.** Build in pure Go (stdlib + `x/text` + Arrow-Go), clean-room from
the COBOL/EBCDIC specifications. No third-party source used.
**Consequences.** Single portable binary, low footprint, no cluster dependency.
We implement (and must test) every decode rule ourselves; this also lets us avoid
known correctness pitfalls (e.g., larger-redefiner sizing) rather than inherit them.

### ADR-2 — Two decode surfaces; `canon` is the source of truth
**Context.** The correctness suite must not depend on the Arrow/Parquet stack.
**Decision.** An Arrow-free `canon` path produces canonical maps and powers the
oracle and `-emit json`; `parquetw` mirrors it for Parquet output and reuses
`canon.DecodeOneRecord` where map values are needed.
**Consequences.** Fast, dependency-light validation; a clear contract ("the
writer must match canon"). Cost: two assembly paths to keep aligned — mitigated
by shared primitives and shared per-record decode.

### ADR-3 — Independent oracle, semantic equality
**Context.** "Match another engine" is a poor spec (engines have bugs; Parquet bytes vary).
**Decision.** Validate against an independent Python oracle by semantic
value-equality.
**Consequences.** We assert *correct*, not *identical*. Fixtures are the
regression contract; adding a feature means adding a fixture.

### ADR-4 — `big.Int` numerics; decimals as fixed-scale strings in canon
**Context.** COBOL decimals reach 18–38 digits; float would lose precision.
**Decision.** Decode integers/decimals via `math/big`; canon emits scaled values
as fixed-scale decimal strings and integers as `int64` (wider → string). Parquet
maps to `Decimal128`/`Int32`/`Int64` by precision.
**Consequences.** Exact decimals end-to-end. Values wider than `int64` surface as
strings in the JSON path by design.

### ADR-5 — Dynamic per-record layout for ODO
**Context.** `OCCURS DEPENDING ON` makes record layout data-dependent.
**Decision.** Detect ODO and switch to a dynamic walk that reads the counter,
sizes the array, and shifts following offsets per record. `variable_size_occurs`
toggles this vs. fixed-max sizing.
**Consequences.** Correct variable records without a padding assumption. A
distinct code path from the static fast path (guarded by ODO detection).

### ADR-6 — Multisegment via redefine selection; Seg_Id join as the writer's hierarchy model
**Context.** One file, multiple record types selected by a discriminator, often
parent/child.
**Decision.** Per record, decode only the matching `REDEFINES` branch. For
hierarchies, the Parquet writer emits the **flat Seg_Id join model** by default;
automatic nesting is opt-in.
**Consequences.** Clean typed rows; heterogeneous segments don't force a wide
sparse union. Reconstruction is a downstream join/explode — the shape lakehouse
engines prefer.

### ADR-7 — Hybrid nested children: LIST<STRUCT> vs JSON, auto-detected
**Context.** Nesting is sometimes wanted directly in Parquet. Children may be
homogeneous (one segment type) or heterogeneous (several).
**Decision.** Homogeneous → native `LIST<STRUCT>` (typed, columnar).
Heterogeneous → a `children_json` string column (CAST to VARIANT downstream).
Auto-detect from the segment map; override with `nest_mode=struct|json`. JSON is
**not** used for homogeneous data, and never for the analytical default — only as
the semi-structured escape hatch for genuinely heterogeneous children.
**Consequences.** Typed nesting where it's clean; a pragmatic, standard
semi-structured column where union types would be forced. Not combinable with
size-based parting (buffered groups can't split mid-parent).

### ADR-8 — Bronze-layer fidelity boundary; no governance in the converter
**Context.** PII/PAN handling is critical but layered.
**Decision.** copyparq faithfully lands bytes and does no masking/tokenization/
shred. Those are consuming-layer (Artio Silver/Gold) concerns.
**Consequences.** A converter that stays a converter; governance stays
field-addressable in the layer that owns policy. `generate_record_bytes`
guarantees nothing is lost regardless of output shape.

### ADR-9 — Intra-machine + stateless-slice parallelism; distributed is a non-goal
**Context.** Files are large (multi-GB), but the platform already has downstream
distributed compute.
**Decision.** Parallelize within a machine (`-shards`, goroutines) and across
machines via stateless `-byte-range` / `-index-slice`, both built on the offset
index. No scheduler/shuffle.
**Consequences.** Simple, dependency-free scaling. Global-state features
(`generate_record_id`, hierarchical seg-ids) fall back to single-shard to keep
IDs correct.

### ADR-10 — Approximate, biased-low part sizing
**Context.** Uniform, block-friendly file sizes help the consuming engine; exact
sizing is impossible pre-write (Parquet compresses).
**Decision.** Wrap output in a byte-counting writer; roll to a new part when
*on-disk bytes + one more row-group's worth* would reach the target. Cut only at
row-group boundaries.
**Consequences.** Parts land **just under** target (the counter also excludes the
buffered batch/footer, further biasing low) — reducing wasted storage blocks.
Approximate by design; not supported with `nest_children`.

### ADR-11 — Standard option-name compatibility with honest gating
**Context.** Familiar option names ease adoption/migration.
**Decision.** `config` recognizes the standard ingestion option surface by name; each option
is marked implemented or recognized-but-pending, and unknown/pending options
error (or warn under `-allow-unimplemented`) rather than silently no-op.
**Consequences.** Drop-in familiarity; no silent divergence from expected
behavior.

### ADR-12 — Corrupt-data tolerance is explicit and opt-in
**Context.** Real mainframe extracts contain malformed records/fields.
**Decision.** `on_record_error=skip|halt` (record level) and
`on_field_error=null` with an optional `_corrupt_fields` list column (field
level). Default is strict (halt/fail).
**Consequences.** One bad record needn't kill a 10M-row job, but tolerance is a
deliberate choice, and what was tolerated is auditable.

### ADR-13 — Configurable namespace; no employer coupling
**Context.** copyparq is a personal xogtatech project kept strictly separate from
any employer.
**Decision.** No employer names in code, configs, or fixtures; namespaces are
configurable; the module lives under `github.com/xogtatech`.
**Consequences.** Clean IP separation and reusability.

---

## 10. Risks & Mitigations

| Risk | Mitigation |
|---|---|
| Two assembly paths (canon/parquetw) drift | Shared `decode` primitives + shared `DecodeOneRecord`; writer contract = "mirror canon" |
| Untested Arrow writer edge cases (list-of-struct, per-part lifecycle) | Isolated files (`writer_nest.go`); decode logic validated; writer flagged for compile-time exercise |
| Part sizing over/undershoot | Biased-low by construction; `batch` (row-group) tunable to tighten |
| Code pages beyond built-ins | `encoding.Register` for custom 256-entry tables |
| Nested heterogeneous schema drift | `nest_mode` override to pin struct-vs-json |

---

## 11. Future Work

- **Beyond parity (differentiation).** Tokenization-at-ingest (FF1 tied to Artio
  DEK/KEK, crypto-shred-ready), direct Iceberg/Delta sinks, cloud-native
  object-store output. A separate track from the parity roadmap.
- **Native VARIANT** output once Arrow/Parquet variant support matures (today the
  heterogeneous path emits a JSON string; VARIANT is a downstream cast).
- **`keep_original`/nesting parity edge combinations** and a structured
  `_corrupt_fields` schema in the writer.
- **Streaming index** for very large variable-length files (current variable
  index reads the file to scan; fixed uses size math only).

---

## 12. Glossary

- **RDW/BDW** — Record/Block Descriptor Word (IBM variable-length framing).
- **DISPLAY / COMP-3 / COMP** — zoned decimal / packed decimal / binary usages.
- **ODO** — `OCCURS DEPENDING ON` (variable-length array).
- **Seg_Id** — generated hierarchy join keys (root / child).
- **Bronze layer** — raw, faithful landing zone in a medallion architecture.
