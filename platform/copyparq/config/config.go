// Package config defines copyparq's configuration surface. It uses the de-facto
// standard COBOL/EBCDIC ingestion option names (string_trimming,
// improved_null_detection, occurs_mapping, rdw/bdw framing, …), so option maps
// from other mainframe tooling port over directly.
//
// Honesty model: recognized options whose behaviour is implemented take effect;
// options that are recognized but not yet implemented are rejected with a clear
// "not yet implemented in this build" error (never silently ignored, which would
// let a user believe e.g. null detection is active when it is not). Unknown
// options are rejected only under pedantic mode.
package config

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Config is the resolved, validated configuration.
type Config struct {
	// --- copybook input ---
	CopybookPath     string
	CopybookContents string

	// --- record format / framing ---
	RecordFormat            RecordFormat
	RecordLength            int
	RecordLengthField       string
	RecordLengthMap         map[string]int
	IsRDWBigEndian          bool
	IsBDWBigEndian          bool
	RDWAdjustment           int
	BDWAdjustment           int
	IsRDWPartOfRecordLength  bool
	FileStartOffset         int
	FileEndOffset           int
	RecordStartOffset       int
	RecordEndOffset         int
	MinimumRecordLength     int
	MaximumRecordLength     int

	// --- encoding ---
	Encoding          Encoding
	EBCDICCodePage    string
	StringTrimming    TrimPolicy

	// --- numeric / type handling (Build 3) ---
	SegmentField          string
	RedefineSegmentIdMap  map[string]string // upper(redefineName) -> segment-id value
	GenerateRecordId      bool
	GenerateRecordBytes   bool
	SchemaKeepOriginal    bool
	DropGroupFillers      bool
	DropValueFillers      bool
	SegmentIdLevel0       string
	SegmentIdLevel1       string
	SegmentIdPrefix       string
	NonTerminals          []string
	Debug                 string // "" | hex
	NestChildren          bool
	NestMode              string // auto (default) | struct | json
	OnFieldError          string // fail (default) | null
	OnShort               string // error (default) | null | pad: short-record handling
	AsciiCharset          string // for encoding=ascii: ascii|latin1|windows-1252
	CorruptFields         bool   // emit a _corrupt_fields list column
	ImprovedNullDetection   bool
	StrictIntegralPrecision bool
	FloatingPointIBM        bool
	StrictSignOverpunch     bool
	FieldCodePages          map[string]string // sanitized field name -> code page
	DisplayPicAlwaysString  bool
	VariableSizeOccurs      bool // default true: ODO uses the counter, not max

	// --- output (copyparq-specific) ---
	Compression string
	BatchSize   int

	// --- behaviour ---
	Pedantic     bool
	OnRecordError string // halt (default) | skip
	InputGzip     bool   // force gzip input (otherwise auto-detected)
	TargetPartMB  int    // approximate part-file size for parted output (0=off)

	// pending holds recognized-but-unimplemented options the caller set, so
	// convert can produce one clear error listing them.
	pending []string
}

type RecordFormat int

const (
	FormatFixed RecordFormat = iota // F / FB
	FormatRDW                       // V
	FormatBDW                       // VB
	FormatASCIIText                 // D / D2 / T  (recognized, not implemented)
)

type Encoding int

const (
	EncodingEBCDIC Encoding = iota
	EncodingASCII                   // recognized, not implemented
)

type TrimPolicy int

const (
	TrimBoth TrimPolicy = iota // default
	TrimNone
	TrimLeft
	TrimRight
	TrimKeepAll
)

// Default returns copyparq defaults.
func Default() Config {
	return Config{
		RecordFormat:            FormatFixed,
		IsRDWBigEndian:          true,
		IsBDWBigEndian:          true,
		IsRDWPartOfRecordLength: true,
		Encoding:                EncodingEBCDIC,
		EBCDICCodePage:          "cp037",
		StringTrimming:          TrimBoth,
		Compression:             "snappy",
		BatchSize:               8192,
		VariableSizeOccurs:      true,
	}
}

// knownOptions is the full recognized surface. The bool is whether the option
// is implemented in the current build.
var knownOptions = map[string]bool{
	// copybook input
	"copybook": true, "copybook_contents": true, "multi_copybook": false,
	// record format / framing
	"record_format": true, "record_length": true,
	"is_rdw_big_endian": true, "is_bdw_big_endian": true,
	"rdw_adjustment": true, "bdw_adjustment": true,
	"is_rdw_part_of_record_length": true,
	"file_start_offset": true, "file_end_offset": true,
	"record_start_offset": true, "record_end_offset": true,
	"minimum_record_length": true, "maximum_record_length": true,
	"record_length_field": true, "record_length_map": true,
	"record_extractor": false,
	// encoding
	"encoding": true, "ebcdic_code_page": true, "string_trimming_policy": true,
	"ascii_charset": true, "ebcdic_code_page_class": false,
	"field_code_page": false, "is_utf16_big_endian": false,
	// numeric / type handling
	"floating_point_format": true, "strict_sign_overpunch": true,
	"improved_null_detection": true, "strict_integral_precision": true,
	"display_pic_always_string": true,
	// occurs
	"variable_size_occurs": true,
	// multisegment / hierarchical
	"segment_field": true, "segment_id_prefix": true,
	"redefine_segment_id_map": true, "generate_record_id": true,
	"generate_record_bytes": true, "generate_seg_id_fields_cnt": false,
	"segment_id_level0": true, "segment_id_level1": true,
	// schema shaping
	"schema_retention_policy": true, "drop_group_fillers": true,
	"drop_value_fillers": true, "filler_naming_policy": false,
	"non_terminals": true,
	// parallelism / performance
	"enable_indexes": false, "input_split_records": false,
	"input_split_size_mb": false,
	// debug / misc
	"debug": true, "pedantic": true,
	// copyparq-specific
	"compression": true, "batch": true, "target_part_mb": true,
	"on_record_error": true, "input_gzip": true,
	"on_field_error": true, "on_short": true, "nest_children": true, "segment_children": true, "corrupt_fields": true, "nest_mode": true,
}

// FromOptions builds a Config from a key=value option map.
func FromOptions(opts map[string]string) (Config, error) {
	c := Default()

	// pedantic first so it governs unknown-key handling below.
	if v, ok := opts["pedantic"]; ok {
		c.Pedantic = parseBool(v, false)
	}

	for rawKey, val := range opts {
		// field_code_page:<codepage> = "FIELD1, FIELD2" (per-field encoding)
		if lk := strings.ToLower(strings.TrimSpace(rawKey)); strings.HasPrefix(lk, "field_code_page:") {
			cp := strings.TrimSpace(rawKey[strings.IndexByte(rawKey, ':')+1:])
			if c.FieldCodePages == nil {
				c.FieldCodePages = map[string]string{}
			}
			for _, fld := range strings.Split(val, ",") {
				name := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fld), "-", "_"))
				if name != "" {
					c.FieldCodePages[name] = cp
				}
			}
			continue
		}
		key := normalizeKey(rawKey)
		implemented, known := lookup(key)
		if !known {
			if c.Pedantic {
				return c, fmt.Errorf("config: unrecognized option %q", rawKey)
			}
			continue // unknown options are ignored unless pedantic mode
		}
		if !implemented {
			c.pending = append(c.pending, rawKey)
			continue
		}
		if err := c.apply(key, val); err != nil {
			return c, err
		}
	}

	sort.Strings(c.pending)
	return c, nil
}

// Pending returns the recognized-but-unimplemented options the caller set.
func (c Config) Pending() []string { return c.pending }

// RequireImplemented returns an error if any set option is not yet implemented.
func (c Config) RequireImplemented() error {
	if len(c.pending) == 0 {
		return nil
	}
	return fmt.Errorf("config: option(s) recognized but not yet implemented in this build: %s "+
		"(see PARAMETERS.md / BACKLOG.md)", strings.Join(c.pending, ", "))
}

func (c *Config) apply(key, val string) error {
	switch key {
	case "copybook":
		c.CopybookPath = val
	case "copybook_contents":
		c.CopybookContents = val
	case "record_format":
		f, err := parseRecordFormat(val)
		if err != nil {
			return err
		}
		c.RecordFormat = f
	case "record_length":
		return setInt(&c.RecordLength, val, key)
	case "record_length_field":
		c.RecordLengthField = strings.TrimSpace(val)
	case "record_length_map":
		m := map[string]int{}
		if err := json.Unmarshal([]byte(val), &m); err != nil {
			return fmt.Errorf("config: record_length_map must be JSON like {\"A\":4}: %w", err)
		}
		c.RecordLengthMap = m
	case "is_rdw_big_endian":
		c.IsRDWBigEndian = parseBool(val, true)
	case "is_bdw_big_endian":
		c.IsBDWBigEndian = parseBool(val, true)
	case "rdw_adjustment":
		return setInt(&c.RDWAdjustment, val, key)
	case "bdw_adjustment":
		return setInt(&c.BDWAdjustment, val, key)
	case "is_rdw_part_of_record_length":
		c.IsRDWPartOfRecordLength = parseBool(val, true)
	case "file_start_offset":
		return setInt(&c.FileStartOffset, val, key)
	case "file_end_offset":
		return setInt(&c.FileEndOffset, val, key)
	case "record_start_offset":
		return setInt(&c.RecordStartOffset, val, key)
	case "record_end_offset":
		return setInt(&c.RecordEndOffset, val, key)
	case "minimum_record_length":
		return setInt(&c.MinimumRecordLength, val, key)
	case "maximum_record_length":
		return setInt(&c.MaximumRecordLength, val, key)
	case "encoding":
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "ebcdic":
			c.Encoding = EncodingEBCDIC
		case "ascii":
			c.Encoding = EncodingASCII
		default:
			return fmt.Errorf("config: unknown encoding %q", val)
		}
	case "ebcdic_code_page":
		c.EBCDICCodePage = val
	case "string_trimming_policy":
		t, err := parseTrim(val)
		if err != nil {
			return err
		}
		c.StringTrimming = t
	case "improved_null_detection":
		c.ImprovedNullDetection = parseBool(val, false)
	case "strict_integral_precision":
		c.StrictIntegralPrecision = parseBool(val, false)
	case "display_pic_always_string":
		c.DisplayPicAlwaysString = parseBool(val, false)
	case "strict_sign_overpunch":
		c.StrictSignOverpunch = parseBool(val, false)
	case "variable_size_occurs":
		c.VariableSizeOccurs = parseBool(val, true)
	case "segment_field":
		c.SegmentField = strings.TrimSpace(val)
	case "generate_record_id":
		c.GenerateRecordId = parseBool(val, false)
	case "generate_record_bytes":
		c.GenerateRecordBytes = parseBool(val, false)
	case "drop_group_fillers":
		c.DropGroupFillers = parseBool(val, false)
	case "drop_value_fillers":
		c.DropValueFillers = parseBool(val, false)
	case "segment_id_level0":
		c.SegmentIdLevel0 = strings.TrimSpace(val)
	case "segment_id_level1":
		c.SegmentIdLevel1 = strings.TrimSpace(val)
	case "segment_id_prefix":
		c.SegmentIdPrefix = strings.TrimSpace(val)
	case "non_terminals":
		for _, p := range strings.Split(val, ",") {
			if p = strings.TrimSpace(p); p != "" {
				c.NonTerminals = append(c.NonTerminals, p)
			}
		}
	case "debug":
		v := strings.ToLower(strings.TrimSpace(val))
		if v == "true" || v == "hex" || v == "1" {
			c.Debug = "hex"
		}
	case "nest_children", "segment_children":
		c.NestChildren = parseBool(val, false)
	case "nest_mode":
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "", "auto", "struct", "json":
			c.NestMode = strings.ToLower(strings.TrimSpace(val))
		default:
			return fmt.Errorf("config: nest_mode must be auto, struct or json")
		}
	case "ascii_charset":
		c.AsciiCharset = strings.TrimSpace(val)
	case "corrupt_fields":
		c.CorruptFields = parseBool(val, false)
	case "on_field_error":
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "", "fail", "null":
			c.OnFieldError = strings.ToLower(strings.TrimSpace(val))
		default:
			return fmt.Errorf("config: on_field_error must be fail or null")
		}
	case "on_short":
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "", "error", "null", "pad":
			c.OnShort = strings.ToLower(strings.TrimSpace(val))
		default:
			return fmt.Errorf("config: on_short must be error, null or pad")
		}
	case "schema_retention_policy":
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "", "collapse_root":
			c.SchemaKeepOriginal = false
		case "keep_original":
			c.SchemaKeepOriginal = true
		default:
			return fmt.Errorf("config: unknown schema_retention_policy %q", val)
		}
	case "redefine_segment_id_map":
		if c.RedefineSegmentIdMap == nil {
			c.RedefineSegmentIdMap = map[string]string{}
		}
		t := strings.TrimSpace(val)
		if strings.HasPrefix(t, "{") {
			m := map[string]string{}
			if err := json.Unmarshal([]byte(t), &m); err != nil {
				return fmt.Errorf("config: redefine_segment_id_map JSON: %w", err)
			}
			for k, v := range m {
				c.RedefineSegmentIdMap[strings.ToUpper(k)] = v
			}
		} else if strings.Contains(t, "=>") {
			parts := strings.SplitN(t, "=>", 2)
			name := strings.ToUpper(strings.TrimSpace(parts[0]))
			c.RedefineSegmentIdMap[name] = strings.TrimSpace(parts[1])
		} else {
			return fmt.Errorf("config: redefine_segment_id_map must be JSON or \"NAME => VALUE\"")
		}
	case "floating_point_format":
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "", "ieee754", "ieee":
			c.FloatingPointIBM = false
		case "ibm", "ibm_hex", "hfp":
			c.FloatingPointIBM = true
		default:
			return fmt.Errorf("config: unknown floating_point_format %q", val)
		}
	case "compression":
		c.Compression = val
	case "batch":
		return setInt(&c.BatchSize, val, key)
	case "pedantic":
		c.Pedantic = parseBool(val, false)
	case "on_record_error":
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "", "halt", "skip":
			c.OnRecordError = strings.ToLower(strings.TrimSpace(val))
		default:
			return fmt.Errorf("config: on_record_error must be halt or skip")
		}
	case "input_gzip":
		c.InputGzip = parseBool(val, false)
	case "target_part_mb":
		return setInt(&c.TargetPartMB, val, key)
	}
	return nil
}

func lookup(key string) (implemented, known bool) {
	// exact match
	if impl, ok := knownOptions[key]; ok {
		return impl, true
	}
	// prefixed families ("field_code_page:NAME", "redefine-segment-id-map:0", …)
	for _, fam := range []string{"field_code_page", "redefine_segment_id_map", "segment_id_level", "segment_children"} {
		if strings.HasPrefix(key, fam) {
			return false, true
		}
	}
	return false, false
}

func normalizeKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	k = strings.ReplaceAll(k, "-", "_")
	// collapse "segment_id_level0" → family "segment_id_level"; keep suffix out
	if i := strings.IndexByte(k, ':'); i >= 0 {
		k = k[:i]
	}
	return k
}

func parseRecordFormat(v string) (RecordFormat, error) {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "", "F", "FB", "FIXED":
		return FormatFixed, nil
	case "V", "RDW", "VARIABLE":
		return FormatRDW, nil
	case "VB", "BDW":
		return FormatBDW, nil
	case "D", "D2", "T":
		return FormatASCIIText, nil
	default:
		return FormatFixed, fmt.Errorf("config: unknown record_format %q", v)
	}
}

func parseTrim(v string) (TrimPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "both":
		return TrimBoth, nil
	case "none":
		return TrimNone, nil
	case "left":
		return TrimLeft, nil
	case "right":
		return TrimRight, nil
	case "keep_all":
		return TrimKeepAll, nil
	default:
		return TrimBoth, fmt.Errorf("config: unknown string_trimming_policy %q", v)
	}
}

func parseBool(v string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "t", "1", "yes":
		return true
	case "false", "f", "0", "no":
		return false
	default:
		return def
	}
}

func setInt(dst *int, v, key string) error {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return fmt.Errorf("config: option %q expects an integer, got %q", key, v)
	}
	*dst = n
	return nil
}
