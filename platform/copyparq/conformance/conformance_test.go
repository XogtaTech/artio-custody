// Package conformance validates copyparq's decode against an independent oracle:
// deterministic fixtures in ../testdata with hand-computed expected values (see
// tools/gen_fixtures.py). It compares the canonical decode projection to the
// oracle, so it runs without the Arrow/Parquet stack:
//
//	go test ./conformance/...
//
// Any external engine can be validated against the same oracle via
// tools/compare_oracle.py — see HARNESS.md.
package conformance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/XogtaTech/gomainframe/canon"
)

type framing struct {
	RecordFormat          string `json:"record_format"`
	RDWBigEndian          *bool  `json:"rdw_big_endian"`
	BDWBigEndian          *bool  `json:"bdw_big_endian"`
	RDWAdjustment         int    `json:"rdw_adjustment"`
	BDWAdjustment         int    `json:"bdw_adjustment"`
	RDWPartOfRecordLength *bool  `json:"rdw_part_of_record_length"`
	RecordStartOffset     int    `json:"record_start_offset"`
	RecordEndOffset       int    `json:"record_end_offset"`
	MinRecordLength       int    `json:"min_record_length"`
	MaxRecordLength       int    `json:"max_record_length"`
}

type decodeOptions struct {
	NullDetection        bool              `json:"null_detection"`
	StrictDecimal        bool              `json:"strict_decimal"`
	FloatIBM             bool              `json:"float_ibm"`
	DisplayString        bool              `json:"display_string"`
	RecordLengthField    string            `json:"record_length_field"`
	RecordLengthMap      map[string]int    `json:"record_length_map"`
	SegmentField         string            `json:"segment_field"`
	RedefineSegmentIdMap map[string]string `json:"redefine_segment_id_map"`
	GenerateRecordId     bool              `json:"generate_record_id"`
	SegmentIdLevel0      string            `json:"segment_id_level0"`
	DropValueFillers     bool              `json:"drop_value_fillers"`
	DropGroupFillers     bool              `json:"drop_group_fillers"`
	SchemaKeepOriginal   bool              `json:"schema_keep_original"`
	GenerateRecordBytes  bool              `json:"generate_record_bytes"`
	SegmentIdPrefix      string            `json:"segment_id_prefix"`
	NonTerminals         string            `json:"non_terminals"`
	Debug                bool              `json:"debug"`
	NestChildren         bool              `json:"nest_children"`
	OnFieldErrorNull     bool              `json:"on_field_error_null"`
	CorruptFields        bool              `json:"corrupt_fields"`
}

type fixture struct {
	Case         string           `json:"case"`
	Copybook     string           `json:"copybook"`
	Data         string           `json:"data"`
	RecordFormat string           `json:"record_format"`
	CodePage     string           `json:"code_page"`
	RecordLength int              `json:"record_length"`
	Framing      *framing         `json:"framing"`
	Options      *decodeOptions   `json:"options"`
	Records      []map[string]any `json:"records"`
}

func TestConformance(t *testing.T) {
	td := filepath.Join("..", "testdata")
	matches, err := filepath.Glob(filepath.Join(td, "*.expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Fatal("no fixtures found; run tools/gen_fixtures.py")
	}

	for _, path := range matches {
		path := path
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var fx fixture
		if err := json.Unmarshal(raw, &fx); err != nil {
			t.Fatalf("%s: %v", path, err)
		}

		t.Run(fx.Case, func(t *testing.T) {
			cbBytes, err := os.ReadFile(filepath.Join(td, fx.Copybook))
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(td, fx.Data))
			if err != nil {
				t.Fatal(err)
			}

			opt := canon.Default()
			opt.CodePage = fx.CodePage
			opt.RecordFormat = fx.RecordFormat
			opt.RecordLength = fx.RecordLength
			if f := fx.Framing; f != nil {
				if f.RecordFormat != "" {
					opt.RecordFormat = f.RecordFormat
				}
				opt.RDWBigEndian = f.RDWBigEndian
				opt.BDWBigEndian = f.BDWBigEndian
				opt.RDWAdjustment = f.RDWAdjustment
				opt.BDWAdjustment = f.BDWAdjustment
				opt.RDWPartOfRecordLength = f.RDWPartOfRecordLength
				opt.RecordStartOffset = f.RecordStartOffset
				opt.RecordEndOffset = f.RecordEndOffset
				opt.MinRecordLength = f.MinRecordLength
				opt.MaxRecordLength = f.MaxRecordLength
			}

			if o := fx.Options; o != nil {
				opt.NullDetection = o.NullDetection
				opt.StrictDecimal = o.StrictDecimal
				opt.FloatIBM = o.FloatIBM
				opt.DisplayAlwaysString = o.DisplayString
				opt.RecordLengthField = o.RecordLengthField
				opt.RecordLengthMap = o.RecordLengthMap
				opt.SegmentField = o.SegmentField
				opt.GenerateRecordId = o.GenerateRecordId
				opt.SegmentIdLevel0 = o.SegmentIdLevel0
				opt.DropValueFillers = o.DropValueFillers
				opt.DropGroupFillers = o.DropGroupFillers
				opt.SchemaKeepOriginal = o.SchemaKeepOriginal
				opt.GenerateRecordBytes = o.GenerateRecordBytes
				opt.SegmentIdPrefix = o.SegmentIdPrefix
				opt.Debug = o.Debug
				opt.NestChildren = o.NestChildren
				opt.OnFieldErrorNull = o.OnFieldErrorNull
				opt.CorruptFields = o.CorruptFields
				if o.NonTerminals != "" {
					opt.NonTerminals = strings.Split(o.NonTerminals, ",")
				}
				if o.RedefineSegmentIdMap != nil {
					m := map[string]string{}
					for k, v := range o.RedefineSegmentIdMap {
						m[strings.ToUpper(k)] = v
					}
					opt.RedefineSegmentIdMap = m
				}
			}

			got, err := canon.DecodeFile(string(cbBytes), data, opt)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(got) != len(fx.Records) {
				t.Fatalf("record count: got %d, want %d", len(got), len(fx.Records))
			}

			// Normalize both sides through JSON so numeric/collection types line up.
			gotNorm := normalize(t, got)
			wantNorm := normalize(t, fx.Records)

			for i := range wantNorm {
				if !reflect.DeepEqual(gotNorm[i], wantNorm[i]) {
					t.Errorf("record %d mismatch:\n got:  %#v\n want: %#v", i, gotNorm[i], wantNorm[i])
				}
			}
		})
	}
}

// normalize round-trips a value through JSON so that both the decoded result
// and the oracle share identical Go types (float64 for numbers, map[string]any
// for objects, []any for arrays).
func normalize(t *testing.T, v any) []map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
