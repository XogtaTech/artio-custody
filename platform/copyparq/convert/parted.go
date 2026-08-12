package convert

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/XogtaTech/gomainframe/copybook"
	"github.com/XogtaTech/gomainframe/encoding"
	"github.com/XogtaTech/gomainframe/reader"

	"github.com/xogtatech/copyparq/config"
	"github.com/xogtatech/copyparq/parquetw"
)

// codePageFor resolves the decoder code page from config (EBCDIC by default, or
// an ASCII charset when encoding=ascii).
func codePageFor(cfg config.Config) string {
	if cfg.Encoding == config.EncodingASCII {
		if cfg.AsciiCharset != "" {
			return cfg.AsciiCharset
		}
		return "ascii"
	}
	return cfg.EBCDICCodePage
}

// behaviourFor maps config to the writer Behaviour (single source of truth,
// shared by the normal and parted writers).
func behaviourFor(cfg config.Config) parquetw.Behaviour {
	return parquetw.Behaviour{
		NullDetection:        cfg.ImprovedNullDetection,
		StrictDecimal:        cfg.StrictIntegralPrecision,
		FloatIBM:             cfg.FloatingPointIBM,
		DisplayString:        cfg.DisplayPicAlwaysString,
		ODOUseMaxSize:        !cfg.VariableSizeOccurs,
		SegmentField:         cfg.SegmentField,
		SegmentIdLevel0:      cfg.SegmentIdLevel0,
		RedefineSegmentIdMap: cfg.RedefineSegmentIdMap,
		GenerateRecordId:     cfg.GenerateRecordId,
		GenerateRecordBytes:  cfg.GenerateRecordBytes,
		OnFieldErrorNull:     cfg.OnFieldError == "null",
		OnShort:              cfg.OnShort,
		SchemaKeepOriginal:   cfg.SchemaKeepOriginal,
		SegmentIdPrefix:      cfg.SegmentIdPrefix,
		Debug:                cfg.Debug != "",
		NonTerminals:         cfg.NonTerminals,
		NestChildren:         cfg.NestChildren,
		NestMode:             cfg.NestMode,
		FieldCodePages:       cfg.FieldCodePages,
	}
}

// RunFilesParted converts a data file into a directory of size-bounded
// part-*.parquet files. Part size is approximate and biased LOW: a part is
// rolled once its finalized on-disk bytes plus another row-group's worth would
// reach the target, so parts land just under targetMB — friendlier to storage
// block sizes. Rolling happens only at row-group boundaries (safe for flat and
// multisegment output). Not supported with nest_children (buffered groups).
func RunFilesParted(copybookPath, dataPath, outDir string, cfg config.Config, targetMB int) (int, error) {
	cbBytes, err := os.ReadFile(copybookPath)
	if err != nil {
		return 0, err
	}
	root, err := copybook.Parse(string(cbBytes))
	if err != nil {
		return 0, err
	}
	if err := copybook.Layout(root); err != nil {
		return 0, err
	}
	copybook.ResolveFillers(root, cfg.DropGroupFillers, cfg.DropValueFillers)
	if cfg.NestChildren {
		return 0, fmt.Errorf("convert: target_part_mb (parted output) is not supported with nest_children")
	}
	if targetMB <= 0 {
		return 0, fmt.Errorf("convert: target_part_mb must be positive")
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
	bhv := behaviourFor(cfg)

	in, err := os.Open(dataPath)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	src, err := wrapGzip(in, cfg.InputGzip)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return 0, err
	}

	target := int64(targetMB) << 20
	partIdx := 0
	var cur *parquetw.Writer
	var curFile *os.File
	openPart := func() error {
		f, err := createOutput(filepath.Join(outDir, fmt.Sprintf("part-%05d.parquet", partIdx)))
		if err != nil {
			return err
		}
		w, err := parquetw.NewWriter(f, root, dec, codec, cfg.BatchSize, bhv)
		if err != nil {
			_ = f.Close()
			return err
		}
		w.SetDBCS(mixed)
		cur, curFile = w, f
		return nil
	}
	if err := openPart(); err != nil {
		return 0, err
	}

	rr := reader.NewWithConfig(src, rcfg)
	skip := cfg.OnRecordError == "skip"
	total, skipped := 0, 0
	var prevBytes, lastDelta int64

	for {
		rec, err := rr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			// A framing/read error means the stream can't be trusted past this
			// point — fail closed rather than finalizing partial output as success.
			_ = cur.Close()
			_ = curFile.Close()
			return total, fmt.Errorf("reading record %d: %w", total+1, err)
		}
		if err := cur.WriteRecord(rec); err != nil {
			if skip {
				skipped++
				continue
			}
			_ = cur.Close()
			_ = curFile.Close()
			return total, fmt.Errorf("writing record %d: %w", total+1, err)
		}
		total++

		if b := cur.BytesWritten(); b > 0 {
			if b > prevBytes {
				lastDelta = b - prevBytes
				prevBytes = b
			}
			// Err low: cut before another row group would push past target.
			if b+lastDelta >= target {
				if err := cur.Close(); err != nil {
					_ = curFile.Close()
					return total, err
				}
				_ = curFile.Close()
				partIdx++
				if err := openPart(); err != nil {
					return total, err
				}
				prevBytes, lastDelta = 0, 0
			}
		}
	}
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "warning: skipped %d unparseable record(s)\n", skipped)
	}
	if err := cur.Close(); err != nil {
		_ = curFile.Close()
		return total, err
	}
	if err := curFile.Close(); err != nil {
		return total, err
	}
	return total, nil
}
