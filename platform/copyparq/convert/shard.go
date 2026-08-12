package convert

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/XogtaTech/gomainframe/copybook"
	"github.com/XogtaTech/gomainframe/reader"

	"github.com/xogtatech/copyparq/config"
	"github.com/xogtatech/copyparq/index"
)

// RunFilesSharded converts a data file into a directory of Parquet part-files,
// decoding contiguous record-aligned shards in parallel (one goroutine and one
// part-file per shard). This is intra-machine parallelism — no cluster.
//
// Sharding is used only when it is safe: fixed/RDW/BDW framing, uncompressed
// input, no record_length_field/ODO (the offset index can't be built without
// decoding), and no cross-record state (generate_record_id / hierarchical
// seg-ids, whose counters must be global). Otherwise it falls back to a single
// part-file.
func RunFilesSharded(copybookPath, dataPath, outDir string, cfg config.Config, nShards int) (int, error) {
	if nShards < 1 {
		nShards = 1
	}
	cbBytes, err := os.ReadFile(copybookPath)
	if err != nil {
		return 0, err
	}
	cb := string(cbBytes)

	root, err := copybook.Parse(cb)
	if err != nil {
		return 0, err
	}
	if err := copybook.Layout(root); err != nil {
		return 0, err
	}
	rcfg, err := readerConfig(cfg, root)
	if err != nil {
		return 0, err
	}

	shardable := nShards > 1 &&
		!cfg.InputGzip &&
		cfg.RecordLengthField == "" &&
		!(copybook.HasODO(root) && cfg.VariableSizeOccurs) &&
		!cfg.GenerateRecordId &&
		cfg.SegmentIdLevel0 == ""

	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return 0, err
	}
	if !shardable {
		return RunFilesWithConfig(copybookPath, dataPath, filepath.Join(outDir, "part-00000.parquet"), cfg)
	}

	f, err := os.Open(dataPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := fi.Size()

	offsets, err := buildOffsets(dataPath, root, rcfg, size)
	if err != nil {
		return 0, err
	}
	if len(offsets) == 0 {
		return 0, nil
	}

	shards := index.Shards(len(offsets), nShards)
	type res struct {
		n   int
		err error
	}
	results := make([]res, len(shards))
	var wg sync.WaitGroup
	for i, sh := range shards {
		wg.Add(1)
		go func(i int, sh [2]int) {
			defer wg.Done()
			start := offsets[sh[0]]
			end := size
			if sh[1] < len(offsets) {
				end = offsets[sh[1]]
			}
			// SectionReader uses ReadAt, which is safe for concurrent use.
			sr := io.NewSectionReader(f, start, end-start)
			part := filepath.Join(outDir, fmt.Sprintf("part-%05d.parquet", i))
			out, err := createOutput(part)
			if err != nil {
				results[i] = res{0, err}
				return
			}
			defer out.Close()
			n, err := RunWithConfig(cb, sr, out, cfg)
			results[i] = res{n, err}
		}(i, sh)
	}
	wg.Wait()

	total := 0
	for i, r := range results {
		if r.err != nil {
			return total, fmt.Errorf("shard %d: %w", i, r.err)
		}
		total += r.n
	}
	return total, nil
}

// RunFilesRange converts only the byte range [start,end) of a data file (end<=0
// means to EOF). The range must be record-aligned; use with an external
// orchestrator that assigns each worker a shard.
func RunFilesRange(copybookPath, dataPath, outPath string, cfg config.Config, start, end int64) (int, error) {
	cbBytes, err := os.ReadFile(copybookPath)
	if err != nil {
		return 0, err
	}
	f, err := os.Open(dataPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if end <= 0 || end > fi.Size() {
		end = fi.Size()
	}
	if start < 0 || start > end {
		return 0, fmt.Errorf("convert: invalid byte range [%d,%d)", start, end)
	}
	out, err := createOutput(outPath)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	return RunWithConfig(string(cbBytes), io.NewSectionReader(f, start, end-start), out, cfg)
}

// RunFilesIndexSlice converts shard `i` of `n` (0-based) by building the record
// offset index and mapping the shard to a byte range. For framework-free
// horizontal scaling: run the binary n times, once per i.
func RunFilesIndexSlice(copybookPath, dataPath, outPath string, cfg config.Config, i, n int) (int, error) {
	if n < 1 || i < 0 || i >= n {
		return 0, fmt.Errorf("convert: invalid index slice %d/%d", i, n)
	}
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
	rcfg, err := readerConfig(cfg, root)
	if err != nil {
		return 0, err
	}
	fi, err := os.Stat(dataPath)
	if err != nil {
		return 0, err
	}
	offsets, err := buildOffsets(dataPath, root, rcfg, fi.Size())
	if err != nil {
		return 0, err
	}
	if len(offsets) == 0 {
		return 0, nil
	}
	shards := index.Shards(len(offsets), n)
	if i >= len(shards) {
		return 0, nil // fewer records than shards
	}
	sh := shards[i]
	start := offsets[sh[0]]
	end := fi.Size()
	if sh[1] < len(offsets) {
		end = offsets[sh[1]]
	}
	return RunFilesRange(copybookPath, dataPath, outPath, cfg, start, end)
}

// buildOffsets returns record-start offsets. Fixed records are computed from the
// file size; variable records require a one-pass index scan.
func buildOffsets(dataPath string, root *copybook.Node, rcfg reader.Config, size int64) ([]int64, error) {
	if rcfg.Format == reader.Fixed {
		rl := rcfg.RecordLength
		if rl == 0 {
			rl = root.RecordLength()
		}
		if rl <= 0 {
			return nil, fmt.Errorf("convert: cannot shard fixed file with non-positive record length")
		}
		var offs []int64
		for p := int64(0); p+int64(rl) <= size; p += int64(rl) {
			offs = append(offs, p)
		}
		return offs, nil
	}
	data, err := os.ReadFile(dataPath)
	if err != nil {
		return nil, err
	}
	return index.Build(data, rcfg)
}
