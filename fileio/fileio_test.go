package fileio_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"
	"github.com/xogtatech/avro/v2"
	"github.com/xogtatech/avro/v2/ocf"

	"github.com/xogtatech/artio-custody/fileio"
)

// upperToken is a stand-in for tokenization: deterministic, distinct per value,
// and shaped like a token (16 hex chars). It also lets a test assert the PAN was
// actually replaced, not merely copied.
func upperToken(_ int64, vals [][]byte) ([]string, error) {
	out := make([]string, len(vals))
	for i, v := range vals {
		if v == nil {
			out[i] = "" // unused: null cells keep null
			continue
		}
		out[i] = fmt.Sprintf("%016x", len(v)*1000+i)
	}
	return out, nil
}

type inRow struct {
	ID     int64   `parquet:"id"`
	PAN    string  `parquet:"pan"`
	Amount float64 `parquet:"amount"`
}

type outRow struct {
	ID     int64   `parquet:"id"`
	Token  string  `parquet:"token"`
	Amount float64 `parquet:"amount"`
}

func writeParquet(t *testing.T, rows []inRow) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := parquet.NewGenericWriter[inRow](&buf)
	if _, err := w.Write(rows); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParquetTransformInPlace(t *testing.T) {
	in := writeParquet(t, []inRow{
		{ID: 1, PAN: "4111111111111111", Amount: 9.99},
		{ID: 2, PAN: "5555555555554444", Amount: 1.50},
		{ID: 3, PAN: "4111111111111111", Amount: 2.00}, // dup PAN, distinct row
	})

	var out bytes.Buffer
	st, err := fileio.TransformParquet(bytes.NewReader(in), int64(len(in)), &out, "pan", "token", 2, upperToken)
	if err != nil {
		t.Fatalf("transform: %v", err)
	}
	if st.Rows != 3 {
		t.Errorf("rows = %d, want 3", st.Rows)
	}

	got, err := parquet.Read[outRow](bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatalf("reading output: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d rows, want 3", len(got))
	}
	for i, r := range got {
		if r.Token == "" || len(r.Token) != 16 {
			t.Errorf("row %d token %q not a 16-hex token", i, r.Token)
		}
		if strings.Contains(r.Token, "4111") || strings.Contains(r.Token, "5555") {
			t.Errorf("row %d token %q looks like it carries the PAN", i, r.Token)
		}
	}
	// Passthrough columns intact, in row order.
	if got[0].ID != 1 || got[1].ID != 2 || got[2].ID != 3 {
		t.Errorf("id passthrough wrong: %v %v %v", got[0].ID, got[1].ID, got[2].ID)
	}
	if got[0].Amount != 9.99 || got[1].Amount != 1.50 || got[2].Amount != 2.00 {
		t.Errorf("amount passthrough wrong: %v", got)
	}

	// The output schema must not carry a "pan" column at all.
	f, _ := parquet.OpenFile(bytes.NewReader(out.Bytes()), int64(out.Len()))
	for _, fld := range f.Schema().Fields() {
		if fld.Name() == "pan" {
			t.Error("output still has a 'pan' column")
		}
	}
}

func TestParquetColumnReader(t *testing.T) {
	in := writeParquet(t, []inRow{
		{ID: 1, PAN: "4111111111111111"},
		{ID: 2, PAN: "5555555555554444"},
	})
	cr, err := fileio.OpenParquetColumn(bytes.NewReader(in), int64(len(in)), "pan")
	if err != nil {
		t.Fatal(err)
	}
	defer cr.Close()

	var all [][]byte
	for {
		var batch [][]byte
		batch, err = cr.Read(batch, 1) // one at a time exercises the batching
		all = append(all, batch...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(all) != 2 || string(all[0]) != "4111111111111111" || string(all[1]) != "5555555555554444" {
		t.Errorf("column reader got %q", all)
	}
}

// ---- avro ------------------------------------------------------------------

const avroSchema = `{
  "type":"record","name":"feed","namespace":"tok",
  "fields":[
    {"name":"id","type":"long"},
    {"name":"pan","type":"string"},
    {"name":"note","type":["null","string"],"default":null}
  ]}`

func writeAvro(t *testing.T, recs []map[string]any) []byte {
	t.Helper()
	s, err := avro.Parse(avroSchema)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	enc, err := ocf.NewEncoderWithSchema(s, &buf)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestAvroTransformInPlace(t *testing.T) {
	in := writeAvro(t, []map[string]any{
		{"id": int64(1), "pan": "4111111111111111", "note": map[string]any{"string": "keep me"}},
		{"id": int64(2), "pan": "5555555555554444", "note": nil},
	})

	var out bytes.Buffer
	st, err := fileio.TransformAvro(bytes.NewReader(in), &out, "pan", "token", 10, upperToken)
	if err != nil {
		t.Fatalf("transform: %v", err)
	}
	if st.Rows != 2 {
		t.Errorf("rows = %d, want 2", st.Rows)
	}

	dec, err := ocf.NewDecoder(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	for dec.HasNext() {
		m := map[string]any{}
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		got = append(got, m)
	}
	if len(got) != 2 {
		t.Fatalf("got %d records, want 2", len(got))
	}
	for i, m := range got {
		if _, ok := m["pan"]; ok {
			t.Errorf("record %d still has a pan field", i)
		}
		tok, ok := m["token"].(string)
		if !ok || len(tok) != 16 {
			t.Errorf("record %d token = %v, want a 16-hex string", i, m["token"])
		}
		if strings.Contains(tok, "4111") || strings.Contains(tok, "5555") {
			t.Errorf("record %d token %q carries the PAN", i, tok)
		}
	}
	if got[0]["id"] != int64(1) {
		t.Errorf("id passthrough wrong: %v", got[0]["id"])
	}
	// The nullable passthrough column must survive both a value and a null.
	if got[0]["note"] == nil {
		t.Error("note value was dropped")
	}
	if got[1]["note"] != nil {
		t.Errorf("note should be null, got %v", got[1]["note"])
	}
}

// ---- hardening: malformed input is an error, never a panic or a hang --------

func TestMalformedInputsAreErrorsNotPanics(t *testing.T) {
	garbage := [][]byte{
		nil,
		[]byte(""),
		[]byte("not a file at all"),
		bytes.Repeat([]byte{0xff}, 512),
		append([]byte("PAR1"), bytes.Repeat([]byte{0x00}, 200)...), // parquet magic, junk body
		[]byte("Obj\x01"), // avro magic, truncated
	}
	for i, g := range garbage {
		t.Run(fmt.Sprintf("case%d", i), func(t *testing.T) {
			// Every entry point must return an error and must not panic.
			if _, err := fileio.TransformParquet(bytes.NewReader(g), int64(len(g)), io.Discard, "pan", "token", 10, upperToken); err == nil {
				t.Error("parquet transform accepted garbage")
			}
			if _, err := fileio.TransformAvro(bytes.NewReader(g), io.Discard, "pan", "token", 10, upperToken); err == nil {
				t.Error("avro transform accepted garbage")
			}
			if cr, err := fileio.OpenParquetColumn(bytes.NewReader(g), int64(len(g)), "pan"); err == nil {
				_, rerr := cr.Read(nil, 10)
				if rerr == nil || rerr == io.EOF {
					t.Error("parquet column reader accepted garbage")
				}
				cr.Close()
			}
			if cr, err := fileio.OpenAvroColumn(bytes.NewReader(g), "pan"); err == nil {
				_, rerr := cr.Read(nil, 10)
				if rerr == nil || rerr == io.EOF {
					t.Error("avro column reader accepted garbage")
				}
				cr.Close()
			}
		})
	}
}

func TestMissingColumnIsAClearError(t *testing.T) {
	in := writeParquet(t, []inRow{{ID: 1, PAN: "4111111111111111"}})
	_, err := fileio.TransformParquet(bytes.NewReader(in), int64(len(in)), io.Discard, "nope", "token", 10, upperToken)
	if !errors.Is(err, fileio.ErrColumnMissing) {
		t.Errorf("missing column error = %v, want ErrColumnMissing", err)
	}
}

func TestWrongColumnTypeIsRejected(t *testing.T) {
	in := writeParquet(t, []inRow{{ID: 1, PAN: "4111111111111111"}})
	// "id" is an int64, not a string/bytes column.
	_, err := fileio.TransformParquet(bytes.NewReader(in), int64(len(in)), io.Discard, "id", "token", 10, upperToken)
	if !errors.Is(err, fileio.ErrColumnType) {
		t.Errorf("wrong-type error = %v, want ErrColumnType", err)
	}
}

func TestOversizedCellIsRejected(t *testing.T) {
	// A single cell far larger than any legitimate scalar must be refused, so a
	// declared-huge string cannot make the process allocate without bound.
	huge := strings.Repeat("9", fileio.MaxCellBytes+1)
	in := writeParquet(t, []inRow{{ID: 1, PAN: huge}})
	_, err := fileio.TransformParquet(bytes.NewReader(in), int64(len(in)), io.Discard, "pan", "token", 10, upperToken)
	if !errors.Is(err, fileio.ErrMalformed) {
		t.Errorf("oversized cell error = %v, want ErrMalformed", err)
	}
}

type nestedRow struct {
	ID    int64 `parquet:"id"`
	Inner struct {
		PAN string `parquet:"pan"`
	} `parquet:"inner"`
}

func TestNestedSchemaIsRejected(t *testing.T) {
	// A nested group is refused rather than parsed — every type accepted is more
	// decoder to attack.
	var buf bytes.Buffer
	w := parquet.NewGenericWriter[nestedRow](&buf)
	if _, err := w.Write([]nestedRow{{ID: 1}}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	_, err := fileio.TransformParquet(bytes.NewReader(buf.Bytes()), int64(buf.Len()), io.Discard, "id", "token", 10, upperToken)
	if !errors.Is(err, fileio.ErrMalformed) {
		t.Errorf("nested schema error = %v, want ErrMalformed", err)
	}
}

func TestNoPANInTransformErrors(t *testing.T) {
	// A transform fn that fails must surface its own error without the harness
	// ever having leaked a cell; and a malformed cell error must not contain the
	// PAN. Build a file whose only PAN would be recognisable if leaked.
	in := writeParquet(t, []inRow{{ID: 1, PAN: "4111111111111111"}})
	boom := errors.New("tokenizer said no")
	_, err := fileio.TransformParquet(bytes.NewReader(in), int64(len(in)), io.Discard, "pan", "token", 10,
		func(int64, [][]byte) ([]string, error) { return nil, boom })
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the fn error", err)
	}
	if strings.Contains(err.Error(), "4111") {
		t.Error("error text leaked the PAN")
	}
}

// hostileAvro is a container whose single block holds payload, built by hand
// because no encoder writes these.
func hostileAvro(schema string, count int64, payload []byte) []byte {
	zz := func(v int64) []byte {
		u := uint64(v<<1) ^ uint64(v>>63)
		var out []byte
		for u >= 0x80 {
			out = append(out, byte(u)|0x80)
			u >>= 7
		}
		return append(out, byte(u))
	}
	sync := make([]byte, 16)
	var b []byte
	b = append(b, "Obj\x01"...)
	b = append(b, zz(1)...)
	b = append(b, zz(11)...)
	b = append(b, "avro.schema"...)
	b = append(b, zz(int64(len(schema)))...)
	b = append(b, schema...)
	b = append(b, zz(0)...)
	b = append(b, sync...)
	b = append(b, zz(count)...)
	b = append(b, zz(int64(len(payload)))...)
	b = append(b, payload...)
	return append(b, sync...)
}

// The three hamba/avro advisories without a fix (GO-2026-5046/5047/5048),
// plus the library container reader's own trust in a declared block size:
// each is a prompt ErrMalformed from both entry points, not a hang, an
// out-of-memory or a panic.
func TestHostileAvroIsRefusedPromptly(t *testing.T) {
	const withTags = `{"type":"record","name":"r","fields":[{"name":"pan","type":"string"},
		{"name":"tags","type":{"type":"map","values":"null"}}]}`
	const withList = `{"type":"record","name":"r","fields":[{"name":"pan","type":"string"},
		{"name":"l","type":{"type":"array","items":"long"}}]}`
	pan := append([]byte{32}, "4111111111111111"...)
	huge := []byte{0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01} // 2^62
	minInt := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}
	cases := map[string][]byte{
		"GO-2026-5046 array count 2^62":   hostileAvro(withList, 1, append(append([]byte{}, pan...), huge...)),
		"GO-2026-5047 array count MinInt": hostileAvro(withList, 1, append(append([]byte{}, pan...), minInt...)),
		"GO-2026-5048 map count 2^62":     hostileAvro(withTags, 1, append(append([]byte{}, pan...), huge...)),
		"string length 2^62":              hostileAvro(withList, 1, huge),
		"record count 2^62":               hostileAvro(withList, 1<<62, pan),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			done := make(chan [2]error, 1)
			go func() {
				_, terr := fileio.TransformAvro(bytes.NewReader(in), io.Discard, "pan", "token", 10, upperToken)
				var rerr error
				cr, err := fileio.OpenAvroColumn(bytes.NewReader(in), "pan")
				if err != nil {
					rerr = err
				} else {
					_, rerr = cr.Read(nil, 10)
					cr.Close()
				}
				done <- [2]error{terr, rerr}
			}()
			select {
			case errs := <-done:
				for _, err := range errs {
					if !errors.Is(err, fileio.ErrMalformed) {
						t.Fatalf("want ErrMalformed, got %v", err)
					}
				}
			case <-time.After(5 * time.Second):
				t.Fatal("a hostile avro file hung the reader")
			}
		})
	}
}
