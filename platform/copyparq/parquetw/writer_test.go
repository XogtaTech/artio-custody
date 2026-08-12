package parquetw

import (
	"bytes"
	"context"
	"testing"

	"github.com/XogtaTech/gomainframe/copybook"
	"github.com/XogtaTech/gomainframe/encoding"
	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/memory"
	"github.com/apache/arrow-go/v18/parquet/compress"
	"github.com/apache/arrow-go/v18/parquet/file"
	"github.com/apache/arrow-go/v18/parquet/pqarrow"
)

// buildRoot parses + lays out a copybook for tests.
func buildRoot(t *testing.T, text string) *copybook.Node {
	t.Helper()
	root, err := copybook.Parse(text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := copybook.Layout(root); err != nil {
		t.Fatalf("layout: %v", err)
	}
	return root
}

// writeAndRead runs records through the Writer and reads the Parquet back into
// an Arrow table.
func writeAndRead(t *testing.T, root *copybook.Node, bhv Behaviour, recs ...[]byte) arrow.Table {
	t.Helper()
	dec, err := encoding.NewDecoderWithPolicy("cp037", encoding.TrimRight)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, err := NewWriter(&buf, root, dec, compress.Codecs.Snappy, 8192, bhv)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	for i, r := range recs {
		if err := w.WriteRecord(r); err != nil {
			t.Fatalf("WriteRecord[%d]: %v", i, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("empty parquet output")
	}
	rdr, err := file.NewParquetReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("parquet reader: %v", err)
	}
	fr, err := pqarrow.NewFileReader(rdr, pqarrow.ArrowReadProperties{}, memory.DefaultAllocator)
	if err != nil {
		t.Fatalf("arrow reader: %v", err)
	}
	tbl, err := fr.ReadTable(context.Background())
	if err != nil {
		t.Fatalf("ReadTable: %v", err)
	}
	return tbl
}

func chunk(t *testing.T, tbl arrow.Table, col int) arrow.Array {
	t.Helper()
	return tbl.Column(col).Data().Chunk(0)
}

// TestScalarRoundTrip is the core writer proof: zoned int, packed decimal (scale
// preserved), and EBCDIC text all survive a write→Parquet→read cycle.
func TestScalarRoundTrip(t *testing.T) {
	root := buildRoot(t, `      01  T-REC.
          05  T-ID    PIC 9(3).
          05  T-AMT   PIC S9(3)V99 COMP-3.
          05  T-NAME  PIC X(4).
`)
	// T-ID 123 -> F1 F2 F3 ; T-AMT 12.34 -> packed 01 23 4C ; T-NAME "AB" -> C1 C2 40 40
	rec := []byte{0xF1, 0xF2, 0xF3, 0x01, 0x23, 0x4C, 0xC1, 0xC2, 0x40, 0x40}
	tbl := writeAndRead(t, root, Behaviour{}, rec)
	defer tbl.Release()

	if tbl.NumRows() != 1 {
		t.Fatalf("rows: got %d want 1", tbl.NumRows())
	}
	if n := tbl.NumCols(); n != 3 {
		t.Fatalf("cols: got %d want 3", n)
	}

	if id := chunk(t, tbl, 0).(*array.Int32).Value(0); id != 123 {
		t.Errorf("t_id: got %d want 123", id)
	}
	// decimal(5,2): unscaled value must be 1234 (i.e. 12.34), scale preserved.
	amt := chunk(t, tbl, 1).(*array.Decimal128).Value(0)
	if got := amt.BigInt().String(); got != "1234" {
		t.Errorf("t_amt unscaled: got %s want 1234", got)
	}
	if name := chunk(t, tbl, 2).(*array.String).Value(0); name != "AB" {
		t.Errorf("t_name: got %q want %q", name, "AB")
	}
}

// TestGeneratedColumns checks record_id and record_bytes.
func TestGeneratedColumns(t *testing.T) {
	root := buildRoot(t, `      01  G-REC.
          05  G-ID  PIC 9(2).
`)
	r1 := []byte{0xF0, 0xF1} // 01
	r2 := []byte{0xF0, 0xF2} // 02
	bhv := Behaviour{GenerateRecordId: true, GenerateRecordBytes: true}
	tbl := writeAndRead(t, root, bhv, r1, r2)
	defer tbl.Release()

	if tbl.NumRows() != 2 {
		t.Fatalf("rows: got %d want 2", tbl.NumRows())
	}
	// columns: g_id, record_id, record_bytes
	if got := chunk(t, tbl, 1).(*array.Int64).Value(0); got != 0 {
		t.Errorf("record_id[0]: got %d want 0", got)
	}
	if got := chunk(t, tbl, 1).(*array.Int64).Value(1); got != 1 {
		t.Errorf("record_id[1]: got %d want 1", got)
	}
	if got := chunk(t, tbl, 2).(*array.String).Value(0); got != "f0f1" {
		t.Errorf("record_bytes[0]: got %q want f0f1", got)
	}
}

// TestOccursList checks a fixed OCCURS becomes a populated LIST column.
func TestOccursList(t *testing.T) {
	root := buildRoot(t, `      01  O-REC.
          05  O-CNT  PIC 9.
          05  O-ITEM PIC 9(2) OCCURS 3 TIMES.
`)
	// O-CNT=3 (F3), items 10,20,30 zoned: F1F0 F2F0 F3F0
	rec := []byte{0xF3, 0xF1, 0xF0, 0xF2, 0xF0, 0xF3, 0xF0}
	tbl := writeAndRead(t, root, Behaviour{}, rec)
	defer tbl.Release()

	lst := chunk(t, tbl, 1).(*array.List)
	vals := lst.ListValues().(*array.Int32)
	if vals.Len() != 3 {
		t.Fatalf("list len: got %d want 3", vals.Len())
	}
	want := []int32{10, 20, 30}
	for i, w := range want {
		if vals.Value(i) != w {
			t.Errorf("item[%d]: got %d want %d", i, vals.Value(i), w)
		}
	}
}
