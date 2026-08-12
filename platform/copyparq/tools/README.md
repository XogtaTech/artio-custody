# Adding EBCDIC code pages and East-Asian languages (`ucm2go.py`)

copyparq does **not** hard-code a zoo of character tables. Beyond the built-in
Latin-1 national + euro family, any additional code page — including the
double-byte Japanese / Korean / Chinese host pages — is added by generating a Go
table from the authoritative **ICU `.ucm`** mapping file. One command, one file,
no edits to the decoder switch.

Why `.ucm`: these are IBM's CDRA mappings published by the ICU project under the
permissive Unicode license (compatible with copyparq's Apache-2.0). They are the
source of truth. Hand-transcribing a code page is forbidden here — a single
wrong glyph is silent corruption on a mainframe extract.

## Where to get the `.ucm` files

ICU ships them in `icu4c/source/data/mappings/` of the `unicode-org/icu`
repository (also mirrored in `unicode-org/icu-data`). Download the raw file for
the CCSID you need, e.g. `ibm-939_P120-1999.ucm`.

## Single-byte page (e.g. legacy Brazil cp275)

```sh
python3 ucm2go.py ibm-275_P100-1995.ucm \
    --page cp275 --aliases cp275,ibm275,275,ebcdic-br --sbcs-only \
    --out ../encoding/cp275_table.go
```

This emits a `[256]rune` table and an `init()` that calls `Register(...)` for
each alias. Drop the file in `encoding/`, rebuild, and `-codepage cp275` works.

## Mixed double-byte language (Japanese / Korean / Chinese)

The mixed host `.ucm` contains **both** halves (the single-byte half and the
double-byte repertoire), so one command produces a complete page — the SBCS half
is emitted inline and registered as `<page>.sbcs` automatically:

```sh
python3 ucm2go.py ibm-939_P120-1999.ucm \
    --page cp939 --aliases cp939,ibm939,939 \
    --out ../encoding/cp939_table.go
```

Drop it in `encoding/`, rebuild, and `-codepage cp939` works end-to-end:
`PIC N` / `PIC G` (`USAGE DISPLAY-1`) fields decode as pure double-byte, and
`PIC X` fields decode with SI/SO (`0x0E`/`0x0F`) shift handling via the mixed
decoder. If you would rather share one SBCS half across several pages, generate
that page separately and pass `--sbcs-page <name>`.

### The five common East-Asian host CCSIDs

| Language | ICU `.ucm` | `--page` | suggested `--aliases` |
|---|---|---|---|
| Japanese (Katakana–Kanji) | `ibm-930_P120-1999` | `cp930` | `cp930,ibm930,930` |
| Japanese (Latin–Kanji) | `ibm-939_P120-1999` | `cp939` | `cp939,ibm939,939` |
| Korean | `ibm-933_P110-1995` | `cp933` | `cp933,ibm933,933` |
| Simplified Chinese | `ibm-935_P110-1999` | `cp935` | `cp935,ibm935,935` |
| Traditional Chinese | `ibm-937_P110-1999` | `cp937` | `cp937,ibm937,937` |

## Safety

* **Truncation guard** — the tool refuses to emit a table unless the `.ucm`
  ends with `END CHARMAP`, so a partially-downloaded file can never produce a
  silently incomplete (corrupting) table.
* **Precision handling** — only roundtrip (`|0`) and codepage→Unicode fallback
  (`|3`) mappings are used, keyed by the native bytes; Unicode→codepage reverse
  fallbacks (`|1`) and substitutions (`|2`) are ignored, since they would
  mis-decode native input.

## Ready-to-run: common single-byte pages

These are single-byte pages that are *not* hand-bundled, because non-Latin
repertoires can't be checked by the Latin invariant gate used for cp273 etc. —
they must come from the authoritative ICU `.ucm`. Each is one command:

```sh
# Greek (IBM875)
python3 ucm2go.py ibm-875_P100-1995.ucm  --page cp875  --aliases cp875,ibm875,875   --sbcs-only --out ../encoding/cp875_table.go
# Cyrillic (IBM1025)
python3 ucm2go.py ibm-1025_P100-1995.ucm --page cp1025 --aliases cp1025,ibm1025,1025 --sbcs-only --out ../encoding/cp1025_table.go
# Legacy Brazil (IBM275 "EBCDIC-BR")
python3 ucm2go.py ibm-275_P100-1995.ucm  --page cp275  --aliases cp275,ibm275,275   --sbcs-only --out ../encoding/cp275_table.go
```

Drop the generated file into `encoding/`, rebuild, and `-codepage cp875` (etc.)
works with no switch edits. (cp875's euro/drachma updates are IBM4971/IBM9067 —
generate those separately if needed.)

## Attribution

Generated files carry a header noting they were produced from an ICU `.ucm`.
When you add pages, keep that header and retain the ICU/Unicode license notice
alongside copyparq's `NOTICE`/`LICENSE`.
