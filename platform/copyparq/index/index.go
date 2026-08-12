// Package index builds a lightweight record-offset index in a single sequential
// pass, without decoding field values. It is the basis for large-file
// processing: a worker can be handed a contiguous slice of record offsets and
// decode that shard independently into its own Parquet part-file, and it is the
// mechanism that lets variable-length files (RDW/BDW) be parallelized at all.
//
// This is intra-machine parallelism (goroutines / independent invocations), not
// distributed cluster parsing — which is a deliberate non-goal (see BACKLOG).
package index

import (
	"encoding/binary"
	"fmt"

	"github.com/XogtaTech/gomainframe/reader"
)

// Build returns the byte offset at which each record begins (including any
// descriptor word), scanning the whole buffer once.
func Build(data []byte, cfg reader.Config) ([]int64, error) {
	switch cfg.Format {
	case reader.Fixed:
		return buildFixed(data, cfg)
	case reader.VariableRDW:
		return buildRDW(data, cfg)
	case reader.VariableBlockedBDW:
		return buildBDW(data, cfg)
	default:
		return nil, fmt.Errorf("index: unknown record format")
	}
}

func buildFixed(data []byte, cfg reader.Config) ([]int64, error) {
	if cfg.RecordLength <= 0 {
		return nil, fmt.Errorf("index: fixed format requires a positive record length")
	}
	var offs []int64
	for pos := 0; pos+cfg.RecordLength <= len(data); pos += cfg.RecordLength {
		offs = append(offs, int64(pos))
	}
	return offs, nil
}

func descLen(b []byte, bigEndian bool) int {
	if bigEndian {
		return int(binary.BigEndian.Uint16(b))
	}
	return int(binary.LittleEndian.Uint16(b))
}

func payloadLen(descValue, adjustment int, partOfLen bool) int {
	eff := descValue + adjustment
	if partOfLen {
		return eff - 4
	}
	return eff
}

func buildRDW(data []byte, cfg reader.Config) ([]int64, error) {
	var offs []int64
	pos := 0
	for pos+4 <= len(data) {
		val := descLen(data[pos:pos+2], cfg.RDWBigEndian)
		n := payloadLen(val, cfg.RDWAdjustment, cfg.RDWPartOfRecordLength)
		if n < 0 || pos+4+n > len(data) {
			return nil, fmt.Errorf("index: malformed RDW at offset %d (payload %d)", pos, n)
		}
		offs = append(offs, int64(pos))
		pos += 4 + n
	}
	return offs, nil
}

func buildBDW(data []byte, cfg reader.Config) ([]int64, error) {
	var offs []int64
	pos := 0
	for pos+4 <= len(data) {
		bval := descLen(data[pos:pos+2], cfg.BDWBigEndian)
		blk := payloadLen(bval, cfg.BDWAdjustment, true)
		if blk < 0 || pos+4+blk > len(data) {
			return nil, fmt.Errorf("index: malformed BDW at offset %d", pos)
		}
		blockEnd := pos + 4 + blk
		inner := pos + 4
		for inner+4 <= blockEnd {
			val := descLen(data[inner:inner+2], cfg.RDWBigEndian)
			n := payloadLen(val, cfg.RDWAdjustment, cfg.RDWPartOfRecordLength)
			if n < 0 || inner+4+n > blockEnd {
				return nil, fmt.Errorf("index: malformed RDW in block at offset %d", inner)
			}
			offs = append(offs, int64(inner))
			inner += 4 + n
		}
		pos = blockEnd
	}
	return offs, nil
}

// Shards splits an offset list into n roughly-equal contiguous ranges, each a
// [start,end) index into the offset slice. Callers hand each range to a worker.
func Shards(total, n int) [][2]int {
	if n < 1 {
		n = 1
	}
	if n > total {
		n = total
	}
	if n == 0 {
		return nil
	}
	out := make([][2]int, 0, n)
	per := total / n
	rem := total % n
	start := 0
	for i := 0; i < n; i++ {
		size := per
		if i < rem {
			size++
		}
		out = append(out, [2]int{start, start + size})
		start += size
	}
	return out
}
