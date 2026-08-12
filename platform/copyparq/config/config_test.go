package config

import (
	"strings"
	"testing"
)

func TestImplementedOptionsApply(t *testing.T) {
	c, err := FromOptions(map[string]string{
		"record_format":                "V",
		"is_rdw_big_endian":            "false",
		"rdw_adjustment":               "-4",
		"is_rdw_part_of_record_length": "false",
		"record_start_offset":          "2",
		"maximum_record_length":        "500",
		"ebcdic_code_page":             "cp500",
		"string_trimming_policy":       "both",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.RecordFormat != FormatRDW {
		t.Errorf("record_format: got %v", c.RecordFormat)
	}
	if c.IsRDWBigEndian {
		t.Errorf("is_rdw_big_endian should be false")
	}
	if c.RDWAdjustment != -4 {
		t.Errorf("rdw_adjustment: got %d", c.RDWAdjustment)
	}
	if c.IsRDWPartOfRecordLength {
		t.Errorf("is_rdw_part_of_record_length should be false")
	}
	if c.RecordStartOffset != 2 || c.MaximumRecordLength != 500 {
		t.Errorf("offsets/limits: %+v", c)
	}
	if c.EBCDICCodePage != "cp500" || c.StringTrimming != TrimBoth {
		t.Errorf("encoding: %+v", c)
	}
	if err := c.RequireImplemented(); err != nil {
		t.Errorf("no pending expected: %v", err)
	}
}

func TestUnknownOption(t *testing.T) {
	if _, err := FromOptions(map[string]string{"not_a_real_option": "x"}); err != nil {
		t.Errorf("non-pedantic should ignore unknown: %v", err)
	}
	_, err := FromOptions(map[string]string{
		"pedantic":          "true",
		"not_a_real_option": "x",
	})
	if err == nil || !strings.Contains(err.Error(), "unrecognized") {
		t.Errorf("pedantic should reject unknown, got %v", err)
	}
}

func TestPendingUnimplemented(t *testing.T) {
	c, err := FromOptions(map[string]string{
		"multi_copybook":         "x.cpy",
		"record_extractor":       "com.example.MyExtractor",
		"ebcdic_code_page_class": "com.example.MyPage",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Pending()) != 3 {
		t.Fatalf("expected 3 pending, got %v", c.Pending())
	}
	if err := c.RequireImplemented(); err == nil {
		t.Errorf("RequireImplemented should error on pending options")
	}
}

func TestBadInt(t *testing.T) {
	if _, err := FromOptions(map[string]string{"record_length": "abc"}); err == nil {
		t.Errorf("expected error for non-integer record_length")
	}
}

func TestASCIIImplemented(t *testing.T) {
	c, err := FromOptions(map[string]string{"record_format": "D"})
	if err != nil {
		t.Fatalf("record_format=D (ASCII text) should now be accepted: %v", err)
	}
	if c.RecordFormat != FormatASCIIText {
		t.Errorf("record_format=D should map to FormatASCIIText, got %v", c.RecordFormat)
	}
}
