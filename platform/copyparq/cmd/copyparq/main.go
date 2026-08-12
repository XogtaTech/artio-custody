// Command copyparq converts an EBCDIC mainframe data file described by a COBOL
// copybook into a Parquet file.
//
//	copyparq -copybook cust.cpy -data cust.dat -out cust.parquet
//	copyparq -copybook cust.cpy -reclen-only
//	copyparq -copybook c.cpy -data c.dat -out c.parquet \
//	         -O record_format=V -O is_rdw_big_endian=true -O rdw_adjustment=-4
//
// Options can be given as friendly flags (-codepage, -format, …) or as
// -O key=value option pairs (repeatable). -O values win on conflict. Recognized
// options that are not yet implemented cause a clear error unless
// -allow-unimplemented is set (they are then skipped with a warning).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/XogtaTech/gomainframe/canon"
	"github.com/xogtatech/copyparq/config"
	"github.com/xogtatech/copyparq/convert"
)

type optionFlags map[string]string

// version is set at build time via -ldflags "-X main.version=<v>"; it defaults
// to "dev" for plain `go build`.
var version = "dev"

func (o optionFlags) String() string { return "" }
func (o optionFlags) Set(kv string) error {
	i := strings.IndexByte(kv, '=')
	if i < 0 {
		return fmt.Errorf("expected key=value, got %q", kv)
	}
	o[strings.TrimSpace(kv[:i])] = kv[i+1:]
	return nil
}

func main() {
	copybookPath := flag.String("copybook", "", "path to the COBOL copybook (required)")
	loadcardPath := flag.String("loadcard", "", "path to a DB2 UNLOAD LOAD control card (schema source, instead of -copybook)")
	dataPath := flag.String("data", "", "path to the EBCDIC data file")
	outPath := flag.String("out", "", "output .parquet path")
	reclenOnly := flag.Bool("reclen-only", false, "print the derived fixed record length and exit")
	emit := flag.String("emit", "parquet", "output mode: parquet | json")
	allowUnimpl := flag.Bool("allow-unimplemented", false, "skip recognized-but-unimplemented options with a warning instead of erroring")
	shards := flag.Int("shards", 1, "parallel shards; when >1, -out is a directory of part-*.parquet")
	byteRange := flag.String("byte-range", "", "convert only byte range START:END (record-aligned) to -out")
	indexSlice := flag.String("index-slice", "", "convert only shard I/N (0-based) to -out, for external orchestration")
	targetPartMB := flag.Int("target-part-mb", 0, "when >0, -out is a directory of size-bounded part-*.parquet files")

	// Friendly flags (seed the option map; -O overrides).
	codepage := flag.String("codepage", "cp037", "EBCDIC code page: cp037 | cp500 | cp1047 | cp1140")
	format := flag.String("format", "fixed", "record format: fixed | rdw | bdw")
	reclen := flag.Int("reclen", 0, "fixed record length override (0 = derive)")
	compression := flag.String("compression", "snappy", "compression: snappy | zstd | gzip | none")
	trim := flag.Bool("trim", true, "trim trailing spaces/NULs on text fields")
	batch := flag.Int("batch", 8192, "rows per Arrow record batch")

	opts := optionFlags{}
	flag.Var(&opts, "O", "ingestion option as key=value (repeatable)")

	showVersion := flag.Bool("version", false, "print version and exit")

	flag.Parse()

	if *showVersion {
		fmt.Printf("copyparq %s\n", version)
		return
	}

	if *copybookPath == "" && *loadcardPath == "" {
		fmt.Fprintln(os.Stderr, "error: -copybook or -loadcard is required")
		flag.Usage()
		os.Exit(2)
	}

	// Seed option map from friendly flags, then let -O win.
	merged := map[string]string{
		"ebcdic_code_page":       *codepage,
		"record_format":          friendlyFormat(*format),
		"compression":            *compression,
		"batch":                  fmt.Sprintf("%d", *batch),
		"string_trimming_policy": trimPolicy(*trim),
	}
	if *reclen > 0 {
		merged["record_length"] = fmt.Sprintf("%d", *reclen)
	}
	for k, v := range opts {
		merged[k] = v
	}

	cfg, err := config.FromOptions(merged)
	if err != nil {
		fatal(err)
	}

	// DB2 UNLOAD (LOAD-card schema source) short-circuits the copybook paths.
	if *loadcardPath != "" {
		n, err := convert.RunDB2Files(*loadcardPath, *dataPath, *outPath, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "conversion failed after %d records: %v\n", n, err)
			os.Exit(1)
		}
		fmt.Printf("wrote %d records to %s\n", n, *outPath)
		return
	}

	if *reclenOnly {
		cb, err := os.ReadFile(*copybookPath)
		if err != nil {
			fatal(err)
		}
		n, err := convert.DeriveRecordLength(string(cb))
		if err != nil {
			fatal(err)
		}
		fmt.Printf("record length: %d bytes\n", n)
		return
	}

	if pending := cfg.Pending(); len(pending) > 0 {
		if *allowUnimpl {
			fmt.Fprintf(os.Stderr, "warning: ignoring not-yet-implemented option(s): %s\n", strings.Join(pending, ", "))
		} else {
			fatal(cfg.RequireImplemented())
		}
	}

	if *emit == "json" {
		if *dataPath == "" {
			fmt.Fprintln(os.Stderr, "error: -data is required for -emit json")
			os.Exit(2)
		}
		if err := emitJSON(*copybookPath, *dataPath, cfg); err != nil {
			fatal(err)
		}
		return
	}

	if *dataPath == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "error: -data and -out are required")
		os.Exit(2)
	}

	if *byteRange != "" {
		var start, end int64
		if _, err := fmt.Sscanf(*byteRange, "%d:%d", &start, &end); err != nil {
			fmt.Fprintf(os.Stderr, "error: -byte-range must be START:END: %v\n", err)
			os.Exit(2)
		}
		n, err := convert.RunFilesRange(*copybookPath, *dataPath, *outPath, cfg, start, end)
		if err != nil {
			fmt.Fprintf(os.Stderr, "conversion failed after %d records: %v\n", n, err)
			os.Exit(1)
		}
		fmt.Printf("wrote %d records to %s (byte range %s)\n", n, *outPath, *byteRange)
		return
	}
	if *indexSlice != "" {
		var i, n int
		if _, err := fmt.Sscanf(*indexSlice, "%d/%d", &i, &n); err != nil {
			fmt.Fprintf(os.Stderr, "error: -index-slice must be I/N: %v\n", err)
			os.Exit(2)
		}
		got, err := convert.RunFilesIndexSlice(*copybookPath, *dataPath, *outPath, cfg, i, n)
		if err != nil {
			fmt.Fprintf(os.Stderr, "conversion failed after %d records: %v\n", got, err)
			os.Exit(1)
		}
		fmt.Printf("wrote %d records to %s (slice %s)\n", got, *outPath, *indexSlice)
		return
	}

	if *targetPartMB > 0 {
		cfg.TargetPartMB = *targetPartMB
	}
	if cfg.TargetPartMB > 0 {
		n, err := convert.RunFilesParted(*copybookPath, *dataPath, *outPath, cfg, cfg.TargetPartMB)
		if err != nil {
			fmt.Fprintf(os.Stderr, "conversion failed after %d records: %v\n", n, err)
			os.Exit(1)
		}
		fmt.Printf("wrote %d records to %s (~%d MB parts)\n", n, *outPath, cfg.TargetPartMB)
		return
	}

	if *shards > 1 {
		n, err := convert.RunFilesSharded(*copybookPath, *dataPath, *outPath, cfg, *shards)
		if err != nil {
			fmt.Fprintf(os.Stderr, "conversion failed after %d records: %v\n", n, err)
			os.Exit(1)
		}
		fmt.Printf("wrote %d records to %s (sharded)\n", n, *outPath)
		return
	}

	n, err := convert.RunFilesWithConfig(*copybookPath, *dataPath, *outPath, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "conversion failed after %d records: %v\n", n, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d records to %s\n", n, *outPath)
}

func friendlyFormat(f string) string {
	switch strings.ToLower(f) {
	case "rdw":
		return "V"
	case "bdw":
		return "VB"
	default:
		return "F"
	}
}

func trimPolicy(trim bool) string {
	if trim {
		return "right"
	}
	return "none"
}

func emitJSON(copybookPath, dataPath string, cfg config.Config) error {
	cb, err := os.ReadFile(copybookPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(dataPath)
	if err != nil {
		return err
	}
	format := "fixed"
	switch cfg.RecordFormat {
	case config.FormatRDW:
		format = "rdw"
	case config.FormatBDW:
		format = "bdw"
	case config.FormatASCIIText:
		format = "d"
	}
	codePage := cfg.EBCDICCodePage
	if cfg.Encoding == config.EncodingASCII {
		codePage = "ascii"
		if cfg.AsciiCharset != "" {
			codePage = cfg.AsciiCharset
		}
	}
	rows, err := canon.DecodeFile(string(cb), data, canon.Options{
		CodePage:             codePage,
		RecordFormat:         format,
		RecordLength:         cfg.RecordLength,
		TrimRight:            cfg.StringTrimming != config.TrimNone && cfg.StringTrimming != config.TrimKeepAll,
		NullDetection:        cfg.ImprovedNullDetection,
		StrictDecimal:        cfg.StrictIntegralPrecision,
		FloatIBM:             cfg.FloatingPointIBM,
		DisplayAlwaysString:  cfg.DisplayPicAlwaysString,
		ODOUseMaxSize:        !cfg.VariableSizeOccurs,
		RecordLengthField:    cfg.RecordLengthField,
		RecordLengthMap:      cfg.RecordLengthMap,
		StrictOverpunch:      cfg.StrictSignOverpunch,
		FieldCodePages:       cfg.FieldCodePages,
		SegmentField:         cfg.SegmentField,
		RedefineSegmentIdMap: cfg.RedefineSegmentIdMap,
		GenerateRecordId:     cfg.GenerateRecordId,
		GenerateRecordBytes:  cfg.GenerateRecordBytes,
		SchemaKeepOriginal:   cfg.SchemaKeepOriginal,
		DropGroupFillers:     cfg.DropGroupFillers,
		DropValueFillers:     cfg.DropValueFillers,
		SegmentIdLevel0:      cfg.SegmentIdLevel0,
		SegmentIdLevel1:      cfg.SegmentIdLevel1,
		SegmentIdPrefix:      cfg.SegmentIdPrefix,
		NonTerminals:         cfg.NonTerminals,
		Debug:                cfg.Debug != "",
		NestChildren:         cfg.NestChildren,
		OnFieldErrorNull:     cfg.OnFieldError == "null",
		OnShort:              cfg.OnShort,
		CorruptFields:        cfg.CorruptFields,
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(rows)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}
