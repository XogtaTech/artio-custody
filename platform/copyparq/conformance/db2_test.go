package conformance

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/XogtaTech/gomainframe/canon"
	"github.com/XogtaTech/gomainframe/db2"
	"github.com/XogtaTech/gomainframe/encoding"
)

// TestDB2Unload decodes the synthetic DB2 UNLOAD fixture through the LOAD-card
// schema source and canon decoder, and checks every field against the
// independently-computed oracle.
func TestDB2Unload(t *testing.T) {
	card, err := os.ReadFile("../testdata/db2/customer.ctl")
	if err != nil {
		t.Skip("db2 fixtures not generated (run tools/gen_db2_fixtures.py)")
	}
	data, err := os.ReadFile("../testdata/db2/customer.dat")
	if err != nil {
		t.Fatal(err)
	}
	ob, err := os.ReadFile("../testdata/db2/customer.oracle.json")
	if err != nil {
		t.Fatal(err)
	}
	var oracle struct {
		RecordLength int                      `json:"record_length"`
		Rows         []map[string]interface{} `json:"rows"`
	}
	if err := json.Unmarshal(ob, &oracle); err != nil {
		t.Fatal(err)
	}

	root, err := db2.Parse(string(card))
	if err != nil {
		t.Fatalf("parse LOAD card: %v", err)
	}
	if root.RecordLength() != oracle.RecordLength {
		t.Fatalf("record length: parser %d, oracle %d", root.RecordLength(), oracle.RecordLength)
	}
	dec, err := encoding.NewDecoder("cp037", true)
	if err != nil {
		t.Fatal(err)
	}
	opt := canon.Default()
	opt.FloatIBM = true // DB2 z/OS FLOAT is hexadecimal floating point

	reclen := oracle.RecordLength
	if len(data) != reclen*len(oracle.Rows) {
		t.Fatalf("data %d bytes != reclen %d * rows %d", len(data), reclen, len(oracle.Rows))
	}
	for i, want := range oracle.Rows {
		rec := data[i*reclen : (i+1)*reclen]
		got, err := canon.DecodeOneRecord(root, rec, dec, opt)
		if err != nil {
			t.Fatalf("row %d decode: %v", i, err)
		}
		for name, wv := range want {
			gv, ok := got[sanitizeKey(name)]
			if !ok {
				t.Errorf("row %d: missing field %s", i, name)
				continue
			}
			if !valuesEqual(gv, wv) {
				t.Errorf("row %d %s: got %v (%T) want %v (%T)", i, name, gv, gv, wv, wv)
			}
		}
	}
}

func sanitizeKey(k string) string {
	return strings.ToLower(strings.ReplaceAll(k, "-", "_"))
}

// valuesEqual compares a canon-decoded value with a JSON oracle value (JSON
// numbers arrive as float64; canon integers are int64, decimals/text are string).
func valuesEqual(got, want interface{}) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	switch g := got.(type) {
	case int64:
		if w, ok := want.(float64); ok {
			return float64(g) == w
		}
	case float64:
		if w, ok := want.(float64); ok {
			if w == 0 {
				return math.Abs(g) < 1e-9
			}
			return math.Abs((g-w)/w) < 1e-9
		}
	case string:
		if w, ok := want.(string); ok {
			return g == w
		}
	}
	return fmt.Sprintf("%v", got) == fmt.Sprintf("%v", want)
}
