// Package convert wires the copybook parser, record reader, decoders and
// Parquet writer into a single pipeline.
package convert

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/XogtaTech/gomainframe/copybook"
	"github.com/XogtaTech/gomainframe/db2"
	"github.com/XogtaTech/gomainframe/encoding"
	"github.com/XogtaTech/gomainframe/lenfield"
	"github.com/XogtaTech/gomainframe/reader"
	"github.com/apache/arrow-go/v18/parquet/compress"

	"github.com/xogtatech/copyparq/config"
	"github.com/xogtatech/copyparq/parquetw"
)

// createOutput creates (or truncates) an output file with 0640 permissions:
// owner read/write, group read, no access for "other". Converted extracts can
// contain sensitive data and must never be world-readable. We chmod as well as
// pass the create mode, so a path that already existed with looser permissions
// is tightened rather than left as-is (O_TRUNC does not change existing perms).
func createOutput(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o640); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Options configures a conversion run.
type Options struct {
	CodePage     string // cp037 | cp500 | cp1047 | cp1140
	RecordFormat string // fixed | rdw | bdw
	RecordLength int    // fixed only; 0 => derive from the copybook
	Compression  string // snappy | zstd | gzip | none
	TrimRight    bool   // trim trailing spaces/NULs on text fields
	BatchSize    int    // rows per Arrow record batch
}

// Default returns sensible defaults (North American EBCDIC, fixed records,
// snappy compression).
func Default() Options {
	return Options{
		CodePage:     "cp037",
		RecordFormat: "fixed",
		Compression:  "snappy",
		TrimRight:    true,
		BatchSize:    8192,
	}
}

// RunWithConfig converts using the full option-map configuration.
func RunWithConfig(copybookText string, in io.Reader, out io.Writer, cfg config.Config) (int, error) {
	if err := cfg.RequireImplemented(); err != nil {
		return 0, err
	}
	root, err := copybook.Parse(copybookText)
	if err != nil {
		return 0, err
	}
	if err := copybook.Layout(root); err != nil {
		return 0, err
	}
	return runWithRoot(root, in, out, cfg)
}

// runWithRoot drives the reader→writer pipeline for an already-laid-out schema
// root — from a copybook (copybook.Parse+Layout) or a DB2 LOAD card (db2.Parse).
func runWithRoot(root *copybook.Node, in io.Reader, out io.Writer, cfg config.Config) (int, error) {
	copybook.ResolveFillers(root, cfg.DropGroupFillers, cfg.DropValueFillers)
	if cfg.NestChildren {
		if cfg.SegmentIdLevel0 == "" {
			return 0, fmt.Errorf("convert: nest_children requires segment_id_level0 (the root marker)")
		}
		if cfg.SchemaKeepOriginal || cfg.Debug != "" || len(cfg.NonTerminals) > 0 {
			return 0, fmt.Errorf("convert: nest_children can't be combined with keep_original, debug or non_terminals")
		}
	}

	rcfg, err := readerConfig(cfg, root)
	if err != nil {
		return 0, err
	}
	dec, mixed, err := encoding.BuildDecoders(codePageFor(cfg), trimPolicy(cfg.StringTrimming))
	if err != nil {
		return 0, err
	}
	codec, err := parseCodec(cfg.Compression)
	if err != nil {
		return 0, err
	}

	w, err := parquetw.NewWriter(out, root, dec, codec, cfg.BatchSize, behaviourFor(cfg))
	if err != nil {
		return 0, err
	}
	w.SetDBCS(mixed)

	if cfg.RecordLengthField != "" {
		prefix, resolver, err := lenfield.Build(root, cfg.RecordLengthField, cfg.RecordLengthMap, dec)
		if err != nil {
			_ = w.Close()
			return 0, err
		}
		rcfg.LengthPrefixSize = prefix
		rcfg.LengthResolver = resolver
	}

	in, err = wrapGzip(in, cfg.InputGzip)
	if err != nil {
		_ = w.Close()
		return 0, err
	}
	rr := reader.NewWithConfig(in, rcfg)
	skip := strings.EqualFold(cfg.OnRecordError, "skip")
	count, skipped := 0, 0
	for {
		rec, err := rr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = w.Close()
			return count, fmt.Errorf("reading record %d: %w", count+1, err)
		}
		if err := w.WriteRecord(rec); err != nil {
			if skip {
				skipped++
				continue
			}
			_ = w.Close()
			return count, fmt.Errorf("writing record %d: %w", count+1, err)
		}
		count++
	}
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "warning: skipped %d unparseable record(s)\n", skipped)
	}
	if err := w.Close(); err != nil {
		return count, err
	}
	return count, nil
}

// RunDB2 converts a DB2 (z/OS) UNLOAD stream described by a LOAD control card —
// the copybook-free schema source. DB2 z/OS FLOAT columns are hexadecimal
// floating point, so HFP is enabled by default (override via
// floating_point_format). The unload is fixed-length by default.
func RunDB2(loadcard string, in io.Reader, out io.Writer, cfg config.Config) (int, error) {
	if err := cfg.RequireImplemented(); err != nil {
		return 0, err
	}
	root, err := db2.Parse(loadcard)
	if err != nil {
		return 0, err
	}
	if !cfg.FloatingPointIBM {
		cfg.FloatingPointIBM = true // DB2 z/OS FLOAT is HFP
	}
	return runWithRoot(root, in, out, cfg)
}

// RunDB2Files is the on-disk wrapper for RunDB2.
func RunDB2Files(loadcardPath, dataPath, outPath string, cfg config.Config) (int, error) {
	card, err := os.ReadFile(loadcardPath)
	if err != nil {
		return 0, err
	}
	in, err := os.Open(dataPath)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	src, err := wrapGzip(in, cfg.InputGzip)
	if err != nil {
		return 0, err
	}
	out, err := createOutput(outPath)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	return RunDB2(string(card), src, out, cfg)
}

// wrapGzip returns a gunzipping reader if the stream begins with the gzip magic
// bytes (or force is set), else the original reader.
func wrapGzip(r io.Reader, force bool) (io.Reader, error) {
	br := bufio.NewReader(r)
	if !force {
		magic, err := br.Peek(2)
		if err != nil || magic[0] != 0x1f || magic[1] != 0x8b {
			return br, nil
		}
	}
	return gzip.NewReader(br)
}

// RunFilesWithConfig is the on-disk wrapper for RunWithConfig. It also honors
// file_start_offset / file_end_offset by windowing the input file.
func RunFilesWithConfig(copybookPath, dataPath, outPath string, cfg config.Config) (int, error) {
	cb := cfg.CopybookContents
	if cb == "" {
		b, err := os.ReadFile(copybookPath)
		if err != nil {
			return 0, err
		}
		cb = string(b)
	}
	f, err := os.Open(dataPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	var in io.Reader = f
	if cfg.FileStartOffset > 0 || cfg.FileEndOffset > 0 {
		fi, err := f.Stat()
		if err != nil {
			return 0, err
		}
		start := int64(cfg.FileStartOffset)
		end := fi.Size() - int64(cfg.FileEndOffset)
		if start < 0 || end < start || end > fi.Size() {
			return 0, fmt.Errorf("convert: file offsets [%d,%d] invalid for %d-byte file", cfg.FileStartOffset, cfg.FileEndOffset, fi.Size())
		}
		in = io.NewSectionReader(f, start, end-start)
	}

	out, err := createOutput(outPath)
	if err != nil {
		return 0, err
	}
	defer out.Close()

	return RunWithConfig(cb, in, out, cfg)
}

func readerConfig(cfg config.Config, root *copybook.Node) (reader.Config, error) {
	var format reader.Format
	switch cfg.RecordFormat {
	case config.FormatFixed:
		format = reader.Fixed
	case config.FormatRDW:
		format = reader.VariableRDW
	case config.FormatBDW:
		format = reader.VariableBlockedBDW
	case config.FormatASCIIText:
		format = reader.ASCIIText
	default:
		return reader.Config{}, fmt.Errorf("convert: unsupported record format")
	}
	recLen := cfg.RecordLength
	if format == reader.Fixed && recLen == 0 {
		recLen = root.RecordLength()
	}
	return reader.Config{
		Format:                format,
		RecordLength:          recLen,
		RDWBigEndian:          cfg.IsRDWBigEndian,
		BDWBigEndian:          cfg.IsBDWBigEndian,
		RDWAdjustment:         cfg.RDWAdjustment,
		BDWAdjustment:         cfg.BDWAdjustment,
		RDWPartOfRecordLength: cfg.IsRDWPartOfRecordLength,
		RecordStartOffset:     cfg.RecordStartOffset,
		RecordEndOffset:       cfg.RecordEndOffset,
		MinRecordLength:       cfg.MinimumRecordLength,
		MaxRecordLength:       cfg.MaximumRecordLength,
	}, nil
}

func trimPolicy(t config.TrimPolicy) encoding.TrimPolicy {
	switch t {
	case config.TrimNone:
		return encoding.TrimNone
	case config.TrimLeft:
		return encoding.TrimLeft
	case config.TrimRight:
		return encoding.TrimRight
	case config.TrimKeepAll:
		return encoding.TrimKeepAll
	default:
		return encoding.TrimBoth
	}
}

// Run converts an EBCDIC stream to Parquet and returns the record count.
func Run(copybookText string, in io.Reader, out io.Writer, opt Options) (int, error) {
	root, err := copybook.Parse(copybookText)
	if err != nil {
		return 0, err
	}
	if err := copybook.Layout(root); err != nil {
		return 0, err
	}

	format, err := parseFormat(opt.RecordFormat)
	if err != nil {
		return 0, err
	}
	recLen := opt.RecordLength
	if format == reader.Fixed && recLen == 0 {
		recLen = root.RecordLength()
	}

	policy := encoding.TrimNone
	if opt.TrimRight {
		policy = encoding.TrimRight
	}
	dec, mixed, err := encoding.BuildDecoders(opt.CodePage, policy)
	if err != nil {
		return 0, err
	}
	codec, err := parseCodec(opt.Compression)
	if err != nil {
		return 0, err
	}

	w, err := parquetw.NewWriter(out, root, dec, codec, opt.BatchSize, parquetw.Behaviour{})
	if err != nil {
		return 0, err
	}
	w.SetDBCS(mixed)

	rr := reader.New(in, format, recLen)
	count := 0
	for {
		rec, err := rr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = w.Close()
			return count, fmt.Errorf("reading record %d: %w", count+1, err)
		}
		if err := w.WriteRecord(rec); err != nil {
			_ = w.Close()
			return count, fmt.Errorf("writing record %d: %w", count+1, err)
		}
		count++
	}
	if err := w.Close(); err != nil {
		return count, err
	}
	return count, nil
}

// RunFiles is a convenience wrapper around Run for on-disk paths.
func RunFiles(copybookPath, dataPath, outPath string, opt Options) (int, error) {
	cb, err := os.ReadFile(copybookPath)
	if err != nil {
		return 0, err
	}
	in, err := os.Open(dataPath)
	if err != nil {
		return 0, err
	}
	defer in.Close()

	out, err := createOutput(outPath)
	if err != nil {
		return 0, err
	}
	defer out.Close()

	return Run(string(cb), in, out, opt)
}

// DeriveRecordLength parses the copybook and returns its fixed record length.
func DeriveRecordLength(copybookText string) (int, error) {
	root, err := copybook.Parse(copybookText)
	if err != nil {
		return 0, err
	}
	if err := copybook.Layout(root); err != nil {
		return 0, err
	}
	return root.RecordLength(), nil
}

func parseFormat(s string) (reader.Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "fixed", "fb", "f":
		return reader.Fixed, nil
	case "rdw", "v", "variable":
		return reader.VariableRDW, nil
	case "bdw", "vb":
		return reader.VariableBlockedBDW, nil
	default:
		return 0, fmt.Errorf("convert: unknown record format %q", s)
	}
}

func parseCodec(s string) (compress.Compression, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "snappy":
		return compress.Codecs.Snappy, nil
	case "zstd":
		return compress.Codecs.Zstd, nil
	case "gzip":
		return compress.Codecs.Gzip, nil
	case "none", "uncompressed":
		return compress.Codecs.Uncompressed, nil
	default:
		return compress.Codecs.Snappy, fmt.Errorf("convert: unknown compression %q", s)
	}
}
