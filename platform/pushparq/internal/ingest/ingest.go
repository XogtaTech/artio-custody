// Package ingest implements pushparq's core logic: schema checks, CDC key
// sets, min/max bounds pruning, and the copy-on-write file rewrite. This
// is deliberately pure arrow-go (the API surface proven across the
// toolchain) — everything iceberg-go lives in internal/ice.
package ingest

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/compute"
	"github.com/apache/arrow-go/v18/arrow/memory"
	"github.com/apache/arrow-go/v18/parquet"
	"github.com/apache/arrow-go/v18/parquet/compress"
	"github.com/apache/arrow-go/v18/parquet/file"
	"github.com/apache/arrow-go/v18/parquet/pqarrow"

	"github.com/xogtatech/pushparq/internal/ice"
	"github.com/xogtatech/pushparq/internal/inmanifest"
)

// ── Schema check ──────────────────────────────────────────────────────

// CheckSchema compares the extract manifest's field list against the
// table's schema at NAME level (case-insensitive): every manifest column
// must exist on the table. Type systems differ between source descriptors
// and Iceberg types, so v1 checks names and reports counts; type-level
// mapping is a later enhancement.
func CheckSchema(mf []inmanifest.Field, tf []ice.SchemaField) error {
	names := make([]string, 0, len(tf))
	for _, f := range tf {
		names = append(names, f.Name)
	}
	return CheckSchemaNames(mf, names)
}

// CheckSchemaNames performs the format-neutral name-level schema check.
func CheckSchemaNames(mf []inmanifest.Field, tableFields []string) error {
	have := make(map[string]bool, len(tableFields))
	for _, name := range tableFields {
		have[strings.ToUpper(name)] = true
	}
	var missing []string
	for _, f := range mf {
		if !have[strings.ToUpper(f.Name)] {
			missing = append(missing, f.Name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("input columns not on table: %s", strings.Join(missing, ", "))
	}
	return nil
}

// ── Key sets ──────────────────────────────────────────────────────────

// KeySet is the change batch's merge-key set plus the min/max of the
// FIRST key column (used for file pruning).
type KeySet struct {
	Keys    map[string]struct{}
	KeyCols []string
	// Pruning range on KeyCols[0], in both representations:
	MinStr, MaxStr string
	MinInt, MaxInt int64
	IsInt          bool
	rangeSet       bool
}

const keySep = "\x00"

// BuildKeySet reads local Parquet batch files and collects composite keys.
func BuildKeySet(paths, keyCols []string) (*KeySet, error) {
	ks := &KeySet{Keys: map[string]struct{}{}, KeyCols: keyCols}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		tbl, err := readParquet(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if err := ks.addTable(tbl); err != nil {
			tbl.Release()
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		tbl.Release()
	}
	if len(ks.Keys) == 0 {
		return nil, fmt.Errorf("change batch contains no rows")
	}
	return ks, nil
}

func (ks *KeySet) addTable(tbl arrow.Table) error {
	cols := make([]*arrow.Column, len(ks.KeyCols))
	for i, name := range ks.KeyCols {
		idx := tbl.Schema().FieldIndices(name)
		if len(idx) == 0 {
			return fmt.Errorf("key column %q not in batch", name)
		}
		cols[i] = tbl.Column(idx[0])
	}
	n := int(tbl.NumRows())
	vals := make([][]string, len(cols))
	for i, c := range cols {
		v, err := columnStrings(c, n)
		if err != nil {
			return fmt.Errorf("key column %q: %w", ks.KeyCols[i], err)
		}
		vals[i] = v
	}
	for r := 0; r < n; r++ {
		parts := make([]string, len(cols))
		for i := range cols {
			parts[i] = vals[i][r]
		}
		ks.Keys[strings.Join(parts, keySep)] = struct{}{}
		ks.trackRange(vals[0][r])
	}
	return nil
}

func (ks *KeySet) trackRange(v string) {
	if iv, err := strconv.ParseInt(v, 10, 64); err == nil {
		if !ks.rangeSet {
			ks.IsInt, ks.MinInt, ks.MaxInt = true, iv, iv
		} else if ks.IsInt {
			if iv < ks.MinInt {
				ks.MinInt = iv
			}
			if iv > ks.MaxInt {
				ks.MaxInt = iv
			}
		}
	} else if ks.rangeSet && ks.IsInt {
		ks.IsInt = false // mixed → fall back to string range
	}
	if !ks.rangeSet || v < ks.MinStr {
		ks.MinStr = v
	}
	if !ks.rangeSet || v > ks.MaxStr {
		ks.MaxStr = v
	}
	ks.rangeSet = true
}

// columnStrings renders a column's values as canonical strings.
// Supported key types: integers and strings (pullparq lands decimals,
// dates and timestamps as strings, so those work as keys too).
func columnStrings(c *arrow.Column, n int) ([]string, error) {
	out := make([]string, 0, n)
	for _, chunk := range c.Data().Chunks() {
		for i := 0; i < chunk.Len(); i++ {
			if chunk.IsNull(i) {
				return nil, fmt.Errorf("NULL merge key at row %d", len(out))
			}
			switch a := chunk.(type) {
			case *array.Int16:
				out = append(out, strconv.FormatInt(int64(a.Value(i)), 10))
			case *array.Int32:
				out = append(out, strconv.FormatInt(int64(a.Value(i)), 10))
			case *array.Int64:
				out = append(out, strconv.FormatInt(a.Value(i), 10))
			case *array.String:
				out = append(out, a.Value(i))
			case *array.LargeString:
				out = append(out, a.Value(i))
			default:
				return nil, fmt.Errorf("unsupported key type %s (use integer or string keys)", chunk.DataType())
			}
		}
	}
	return out, nil
}

// ── Pruning ───────────────────────────────────────────────────────────

// Prune returns the data files whose [lower, upper] bounds on the first
// key column overlap the batch's key range — the files a CoW apply must
// rewrite. Files lacking bounds for the column cannot be pruned and are
// kept (correctness over optimism). Bounds use Iceberg single-value
// binary serialization: int64 = 8-byte little-endian, string = UTF-8.
func Prune(files []ice.DataFileInfo, ks *KeySet) (affected []ice.DataFileInfo, prunedCount int) {
	col := ks.KeyCols[0]
	for _, f := range files {
		lo, hasLo := f.Lower[col]
		hi, hasHi := f.Upper[col]
		if !hasLo || !hasHi {
			affected = append(affected, f)
			continue
		}
		if ks.IsInt && len(lo) == 8 && len(hi) == 8 {
			fLo := int64(binary.LittleEndian.Uint64(lo))
			fHi := int64(binary.LittleEndian.Uint64(hi))
			if fHi < ks.MinInt || fLo > ks.MaxInt {
				prunedCount++
				continue
			}
		} else {
			fLo, fHi := string(lo), string(hi)
			if fHi < ks.MinStr || fLo > ks.MaxStr {
				prunedCount++
				continue
			}
		}
		affected = append(affected, f)
	}
	return affected, prunedCount
}

// ── Copy-on-write rewrite ─────────────────────────────────────────────

// RewriteDrop reads a Parquet data file's bytes, drops every row whose
// composite key is in the batch key set, and returns the rewritten file
// bytes plus (kept, dropped) row counts. dropped==0 means the file was a
// pruning false positive and need not be replaced. kept==0 means the file
// is fully superseded: delete without a replacement.
func RewriteDrop(ctx context.Context, data []byte, ks *KeySet) (out []byte, kept, dropped int64, err error) {
	tbl, err := readParquet(data)
	if err != nil {
		return nil, 0, 0, err
	}
	defer tbl.Release()

	// Key strings for every row, in table order.
	n := int(tbl.NumRows())
	keyVals := make([][]string, len(ks.KeyCols))
	for i, name := range ks.KeyCols {
		idx := tbl.Schema().FieldIndices(name)
		if len(idx) == 0 {
			return nil, 0, 0, fmt.Errorf("key column %q not in data file", name)
		}
		v, err := columnStrings(tbl.Column(idx[0]), n)
		if err != nil {
			return nil, 0, 0, err
		}
		keyVals[i] = v
	}

	// Keep mask.
	mem := memory.NewGoAllocator()
	mb := array.NewBooleanBuilder(mem)
	defer mb.Release()
	for r := 0; r < n; r++ {
		parts := make([]string, len(ks.KeyCols))
		for i := range ks.KeyCols {
			parts[i] = keyVals[i][r]
		}
		_, hit := ks.Keys[strings.Join(parts, keySep)]
		mb.Append(!hit)
		if hit {
			dropped++
		} else {
			kept++
		}
	}
	if dropped == 0 {
		return nil, kept, 0, nil // pruning false positive; caller skips
	}
	mask := mb.NewBooleanArray()
	defer mask.Release()

	// Filter the whole table by the mask, then serialize.
	// SEAM-lite: compute.FilterTable is the arrow-go compute kernel; if
	// its shape drifted, the fallback is per-column manual copies.
	filtered, err := compute.FilterTable(ctx, tbl, compute.NewDatumWithoutOwning(mask),
		compute.DefaultFilterOptions())
	if err != nil {
		return nil, 0, 0, fmt.Errorf("filter: %w", err)
	}
	defer filtered.Release()

	var buf bytes.Buffer
	props := parquet.NewWriterProperties(parquet.WithCompression(compress.Codecs.Snappy))
	fw, err := pqarrow.NewFileWriter(tbl.Schema(), &buf, props, pqarrow.DefaultWriterProps())
	if err != nil {
		return nil, 0, 0, err
	}
	if err := fw.WriteTable(filtered, 64*1024); err != nil {
		_ = fw.Close()
		return nil, 0, 0, fmt.Errorf("write rewritten file: %w", err)
	}
	if err := fw.Close(); err != nil {
		return nil, 0, 0, err
	}
	return buf.Bytes(), kept, dropped, nil
}

func readParquet(data []byte) (arrow.Table, error) {
	pf, err := file.NewParquetReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("open parquet: %w", err)
	}
	fr, err := pqarrow.NewFileReader(pf, pqarrow.ArrowReadProperties{}, memory.NewGoAllocator())
	if err != nil {
		return nil, fmt.Errorf("arrow reader: %w", err)
	}
	tbl, err := fr.ReadTable(context.Background())
	if err != nil {
		return nil, fmt.Errorf("read table: %w", err)
	}
	return tbl, nil
}
