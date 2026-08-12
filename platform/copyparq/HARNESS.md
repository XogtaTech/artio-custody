# Conformance Harness

The harness makes ODO, multisegment, and null-handling **safe to build** by
pinning behaviour to an independent oracle before those features exist.

## The key idea: an independent oracle

No external engine is treated as the source of truth — they carry their own bug histories.
Instead, `tools/gen_fixtures.py` emits deterministic fixtures with
**hand-computed expected values** (the oracle). copyparq is validated *against
the oracle*. Any external engine can be corroborated the same way; agreement is
corroboration, not the
definition of correct.

Also note: "byte-identical Parquet vs any engine" is **not** the bar and never can
be — arrow-go and Spark's parquet-mr differ in row-group sizing, encodings,
dictionary pages, and metadata. The bar is **value-identical**, compared
semantically (numeric equality via `Decimal`, trimmed-text equality). This makes
int-vs-decimal mapping differences invisible, which is exactly what we want
while that mapping decision is still open.

## Layout

```
tools/gen_fixtures.py            generates testdata/*.{cpy,dat,expected.json}
testdata/                        fixtures + oracle (committed)
canon/                           arrow-free canonical decode projection
conformance/conformance_test.go  copyparq decode vs oracle (offline, no Arrow)
tools/compare_oracle.py          any engine's Parquet vs oracle (semantic)
```

## Running it

### 1. copyparq vs oracle (offline, no dependencies beyond x/text)
```bash
go test ./conformance/...
```
This decodes every fixture through `canon` (the same decoders the Parquet writer
uses) and compares to the oracle. No Arrow, no Spark, no network.

Eyeball a single case as canonical JSON:
```bash
go run ./cmd/copyparq -copybook testdata/types.cpy -data testdata/types.dat -emit json
```

### 2. copyparq Parquet vs oracle (end-to-end, needs Arrow + pyarrow)
```bash
go run ./cmd/copyparq -copybook testdata/types.cpy -data testdata/types.dat -out out/types.parquet
python3 tools/compare_oracle.py types out/types.parquet
```

## Current fixture coverage (green baseline)

| Case | Exercises |
|---|---|
| `types` | zoned signed/unsigned (incl. overpunch), packed signed/unsigned/scaled, binary halfword/fullword/doubleword |
| `occurs_group` | nested GROUP (struct) + fixed OCCURS of alnum and packed (lists) |
| `redefines` | equal-size REDEFINES (both interpretations emitted) |

## Slots reserved for upcoming features

When these land, add fixtures here first, then implement against them:

- `odo_*` — OCCURS DEPENDING ON true variable size. Generator must emit records
  of differing length driven by a counter field; oracle carries the real element
  counts.
- `multiseg_*` — multi-record-type via `record_length_map` / segment→redefine
  selection. Oracle groups expected rows by record type.
- `nulls_*` — low-values / all-spaces fields. Oracle marks them `null`; only
  passes once null detection is implemented (keep skipped/xfail until then).

Keeping the baseline green while these sit as explicit pending fixtures is the
whole point: every new feature lands against a reference instead of against
assumptions.
