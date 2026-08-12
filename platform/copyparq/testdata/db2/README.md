# DB2 UNLOAD conformance fixtures

Synthetic DB2 (z/OS) UNLOAD fixtures for the (in-progress) DB2 schema-source
support. Generated and round-trip verified by `tools/gen_db2_fixtures.py`.

Per fixture:

| file | role |
| --- | --- |
| `<name>.ctl` | the LOAD control card — the **schema source** (DB2's copybook-equivalent) |
| `<name>.dat` | the EBCDIC binary unload data (fixed-length records) |
| `<name>.oracle.json` | hand-computed expected decoded values (independent of the Go decoder) |

## Why synthetic

Correctness is checked against an independent, Python-computed oracle — not
against real DB2 output, which carries no ground truth. The oracle is derived by
encoding known values and decoding the bytes back independently, so the Go
decode path is validated against math, not against itself.

## DB2 z/OS physical formats encoded here

| DB2 type | LOAD card | bytes | encoding |
| --- | --- | --- | --- |
| `CHAR(n)` | `CHAR(n)` | n | EBCDIC, `0x40` space-padded |
| `VARCHAR(n)` | `VARCHAR` | 2 + n | big-endian length, then EBCDIC (fixed area) |
| `SMALLINT` | `SMALLINT` | 2 | big-endian two's-complement |
| `INTEGER` | `INTEGER` | 4 | big-endian two's-complement |
| `BIGINT` | `BIGINT` | 8 | big-endian two's-complement |
| `DECIMAL(p,s)` | `DECIMAL(p,s)` | ⌈(p+1)/2⌉ | packed decimal, sign nibble `C`/`D` |
| `DOUBLE` | `FLOAT` | 8 | IBM hexadecimal floating point (HFP) |
| `DATE` | `DATE EXTERNAL` | 10 | EBCDIC `YYYY-MM-DD` |
| `TIMESTAMP` | `TIMESTAMP EXTERNAL` | 26 | EBCDIC `YYYY-MM-DD-HH.MM.SS.NNNNNN` |
| nullable | `NULLIF(pos)=X'FF'` | +1 | 1-byte null indicator (`0xFF` = null) |

`POSITION(start:end)` is 1-based inclusive and gives absolute offset + length
directly — so no layout computation is needed, unlike a copybook. The DB2 parser
maps each clause to the same `copybook.Node` (offset = start−1, length =
end−start+1, usage/category from the type) and reuses the existing decode +
Parquet pipeline.

Regenerate with:

```sh
python3 tools/gen_db2_fixtures.py
```
