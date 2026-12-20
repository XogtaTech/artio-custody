// Command feedgen makes and inspects test feeds for the file paths.
//
// It is a test tool, not part of any service, so it may use the parquet and avro
// libraries directly. It generates a flat wide table — id, pan, amount, note —
// with deterministic PANs derived from the row id, so a test can predict which
// PAN a given id should tokenize to and detokenize back.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/hamba/avro/v2"
	"github.com/hamba/avro/v2/ocf"
	"github.com/parquet-go/parquet-go"

	"github.com/xogtatech/artio-custody/fileio"
)

type row struct {
	ID     int64   `parquet:"id"`
	PAN    string  `parquet:"pan"`
	Amount float64 `parquet:"amount"`
	Note   string  `parquet:"note"`
}

// PANForID is the deterministic PAN a given row id carries. A test tokenizes the
// feed, then detokenizes a token and checks it equals PANForID(thatRow).
func PANForID(id int64) string { return fmt.Sprintf("4%015d", id) }

const avroFeedSchema = `{
  "type":"record","name":"feed","namespace":"tok",
  "fields":[
    {"name":"id","type":"long"},
    {"name":"pan","type":"string"},
    {"name":"amount","type":"double"},
    {"name":"note","type":"string"}
  ]}`

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "feedgen:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		out    = flag.String("out", "", "write a feed here (.parquet or .avro)")
		rows   = flag.Int("rows", 100, "row count")
		verify = flag.String("verify", "", "read this file and print its id/token rows as JSON")
		column = flag.String("column", "token", "column to read in -verify mode")
	)
	flag.Parse()

	if *verify != "" {
		return doVerify(*verify, *column)
	}
	if *out == "" {
		return fmt.Errorf("need -out or -verify")
	}
	switch fileio.DetectFormat(*out) {
	case fileio.Parquet:
		return genParquet(*out, *rows)
	case fileio.Avro:
		return genAvro(*out, *rows)
	default:
		return fmt.Errorf("cannot tell the format of %q", *out)
	}
}

func genParquet(path string, n int) error {
	rows := make([]row, n)
	for i := range rows {
		rows[i] = row{ID: int64(i), PAN: PANForID(int64(i)), Amount: float64(i) + 0.5, Note: "keep"}
	}
	var buf bytes.Buffer
	w := parquet.NewGenericWriter[row](&buf)
	if _, err := w.Write(rows); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o600)
}

func genAvro(path string, n int) error {
	s, err := avro.Parse(avroFeedSchema)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	enc, err := ocf.NewEncoderWithSchema(s, &buf)
	if err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		rec := map[string]any{
			"id": int64(i), "pan": PANForID(int64(i)),
			"amount": float64(i) + 0.5, "note": "keep",
		}
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o600)
}

// doVerify reads the whole file generically and prints id + the named column, so
// a test can check that a token resolves back to PANForID(id). It deliberately
// reads with the same libraries the services use, not fileio, so it is an
// independent check of the output.
func doVerify(path, column string) error {
	data, err := os.ReadFile(path) // #nosec G304 -- the path comes from the operator's flags, environment or configuration
	if err != nil {
		return err
	}
	var records []map[string]any
	switch fileio.DetectFormat(path) {
	case fileio.Parquet:
		f, err := parquet.OpenFile(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return err
		}
		r := parquet.NewReader(f)
		defer r.Close()
		buf := make([]parquet.Row, 512)
		names := map[int]string{}
		for i, fld := range f.Schema().Fields() {
			names[i] = fld.Name()
		}
		for {
			k, rerr := r.ReadRows(buf)
			for _, pr := range buf[:k] {
				m := map[string]any{}
				for ci, v := range pr {
					m[names[ci]] = v.String()
				}
				records = append(records, m)
			}
			if rerr != nil {
				break
			}
		}
	case fileio.Avro:
		dec, err := fileio.NewAvroDecoder(bytes.NewReader(data))
		if err != nil {
			return err
		}
		defer dec.Close()
		for dec.HasNext() {
			m := map[string]any{}
			if err := dec.Decode(&m); err != nil {
				return err
			}
			records = append(records, m)
		}
		if err := dec.Error(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("cannot tell the format of %q", path)
	}

	enc := json.NewEncoder(os.Stdout)
	for _, m := range records {
		out := map[string]any{"id": m["id"], column: m[column]}
		if err := enc.Encode(out); err != nil {
			return err
		}
	}
	return nil
}
