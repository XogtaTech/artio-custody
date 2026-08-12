# copyparq — Parameter Reference

copyparq exposes ~60 ingestion options (the de-facto standard surface for COBOL/EBCDIC tooling); this reference lists them and copyparq
exposes ~7 today. This is the honest option-by-option picture.

Legend: ✅ supported · ⚠️ partial · ❌ missing · ➕ copyparq-only

## Copybook input
| Option | copyparq | Status |
|---|---|---|
| `copybook` (path) | `-copybook` | ✅ |
| `copybook_contents` (inline) | library `convert.Run(copybookText,…)` | ✅ (API) |
| multiple copybooks | — | ❌ |

## Record format / framing
| Option | copyparq | Status |
|---|---|---|
| `record_format` F/FB | `-format fixed` | ✅ |
| `record_format` V (RDW) | `-format rdw` / `-O record_format=V` | ✅ endianness + adjustment configurable |
| `record_format` VB (BDW) | `-format bdw` / `-O record_format=VB` | ✅ endianness + adjustment configurable |
| `record_format` D/D2/T (ASCII text) | `-O record_format=D` | ✅ |
| `record_length` | `-reclen` / `-O record_length` | ✅ |
| `record_length_field` | `-O record_length_field=NAME` | ✅ per-record length from a field |
| `record_length_map` (`{"A":4,"B":7}`) | `-O record_length_map=...` | ✅ length by discriminator value |
| `on_short` (short-record policy) | `-O on_short=error\|null\|pad` | ✅ `error` (default) rejects; `null` nulls the missing trailing fields; `pad` zero-pads to layout width |
| `is_rdw_big_endian` | `-O is_rdw_big_endian` | ✅ |
| `is_rdw_part_of_record_length` | `-O is_rdw_part_of_record_length` | ✅ |
| `rdw_adjustment` / `bdw_adjustment` | `-O rdw_adjustment` / `-O bdw_adjustment` | ✅ |
| `is_bdw_big_endian` | `-O is_bdw_big_endian` | ✅ |
| `minimum_record_length` / `maximum_record_length` | `-O minimum_record_length` / … | ✅ Also enforced *before* allocation for length-field/RDW/BDW records; without an explicit `maximum_record_length`, a 256 MiB per-record safety cap guards against a corrupt length driving a huge allocation. |
| `file_start_offset` / `file_end_offset` | `-O file_start_offset` / … | ✅ |
| `record_start_offset` / `record_end_offset` | `-O record_start_offset` / … | ✅ |
| custom `record_extractor` / record header parser | recognized | ⚠️ recognized, not implemented |

## Encoding
| Option | copyparq | Status |
|---|---|---|
| `encoding` ebcdic | default | ✅ |
| `encoding` ascii + `ascii_charset` | `-O encoding=ascii -O ascii_charset=latin1` | ✅ |
| `ebcdic_code_page` | `-codepage` / `-O ebcdic_code_page` | ✅ cp037, cp273, cp277, cp278, cp280, cp284, cp285, cp297, cp500, cp871, cp1047, cp1140–cp1149 (US + German/Nordic/Italian/Spanish/UK/French/Icelandic/International + all euro variants); more via `Register` |
| `ebcdic_code_page_class` (custom) | — | ❌ |
| `field_code_page:xxx` (per-field) | — | ❌ |
| `is_utf16_big_endian` (PIC N) | — | ❌ |

## Numeric / type handling
| Option | copyparq | Status |
|---|---|---|
| `floating_point_format` IEEE754 | default | ✅ |
| `floating_point_format` IBM (HFP) | `-O floating_point_format=ibm` | ✅ |
| `strict_sign_overpunch` | recognized | ⚠️ recognized, not implemented |
| `improved_null_detection` | `-O improved_null_detection=true` | ✅ (low-values / all-spaces → null) |
| `strict_integral_precision` (always decimal(n)) | `-O strict_integral_precision=true` | ✅ |
| `display_pic_always_string` | recognized | ⚠️ recognized, not implemented |
| COMP-9 (little-endian binary) | copybook usage | ✅ |
| COMP-3U (unsigned packed) | copybook usage | ✅ |

## OCCURS
| Option | copyparq | Status |
|---|---|---|
| fixed `OCCURS` | list | ✅ |
| `OCCURS DEPENDING ON` (`variable_size_occurs`) | `-O variable_size_occurs` | ✅ dynamic per-record sizing |

## Multisegment / hierarchical
| Option | copyparq | Status |
|---|---|---|
| `segment_field` | — | ❌ |
| `segment_id_level0/1/…` | — | ❌ |
| `segment_id_prefix` | — | ❌ |
| `redefine-segment-id-map:N` | — | ❌ |
| `segment-children:N` (hierarchical rebuild) | — | ❌ |
| `generate_record_id` | — | ❌ |
| `generate_record_bytes` | — | ❌ |
| `generate_seg_id_fields_cnt` | — | ❌ |

## Schema shaping
| Option | copyparq | Status |
|---|---|---|
| `schema_retention_policy` collapse_root | default behaviour | ⚠️ collapse only, no option to keep |
| `schema_retention_policy` keep_original | `-O schema_retention_policy=keep_original` | ✅ |
| `drop_group_fillers` / `drop_value_fillers` | `-O drop_*_fillers=true` | ✅ (fillers also auto-renamed) |
| `filler_naming_policy` | — | ❌ |
| `non_terminals` (keep group as string) | `-O non_terminals=NAME` | ✅ |
| `string_trimming_policy` both/none/left/right | `-O string_trimming_policy` | ✅ (keep_all ≈ none) |

## Parallelism / performance
| Option | copyparq | Status |
|---|---|---|
| `enable_indexes` | — | ❌ (see BACKLOG "Large-file processing") |
| `input_split_records` / `input_split_size_mb` | — | ❌ |
| compressed **input** (gzip/bzip2) | — | ❌ (backlog) |

| `target_part_mb` (copyparq) | `-target-part-mb 128` | ✅ size-bounded part-*.parquet (approx, biased low) |

## Debug / misc
| Option | copyparq | Status |
|---|---|---|
| `debug` (hex columns) | `-O debug=hex` | ✅ |
| `pedantic` (reject unknown options) | `-O pedantic=true` | ✅ |

## Option surface

All ~60 standard option names are **recognized** by the config layer
(`config/config.go`) and accepted via `-O key=value`, so existing
`.option()` maps port over. Options that are implemented take effect; options
recognized-but-not-yet-implemented fail with a clear error (or are skipped with
`-allow-unimplemented`) rather than silently no-op'ing. Unknown options are
rejected under `-O pedantic=true`.

## copyparq-only (different tool, not parity gaps)
| copyparq | Note |
|---|---|
| `-compression snappy/zstd/gzip/none` | ➕ output Parquet codec (written directly) |
| `-emit json` | ➕ canonical decode to stdout, no Parquet |
| `-reclen-only` | ➕ print derived record length |
| `-batch` | ➕ Arrow record-batch sizing |

## Summary
Common-path parity is decent for **fixed-length EBCDIC with standard types**.
The missing options cluster exactly where the feature gaps are (BACKLOG/GAP-ANALYSIS):
variable-length framing knobs, multisegment, null detection, schema shaping, and
the long tail of code pages / type toggles. None are architecturally blocked.

## Output file permissions

Converted extracts can contain sensitive data, so copyparq never writes
world-readable output. Output **directories** (parted/sharded modes) are created
`0750` (owner rwx, group r-x) and output **files** are created `0640` (owner rw,
group r) — group can read results, "other" has no access. Existing files are
chmod-ed to `0640` on overwrite rather than keeping looser permissions.
