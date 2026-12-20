// Package shard implements the sorted immutable lookup structure from section 8
// of the design.
//
// The layout is an LSM. New batches land in a small in-memory delta;
// compaction folds them into sorted, non-overlapping shards on disk. A lookup
// is the union of the two:
//
//	shards (up to watermark W)  ∪  delta (everything after W)
//
// # No Bloom filters
//
// pan_hmac is uniformly distributed and we control compaction, so shards are
// built as non-overlapping hash ranges and routing is arithmetic rather than
// probabilistic. A global filter would only ever answer "definitely new", which
// saves one probe immediately before a synchronous commit — worthless. Per-shard
// filters are unnecessary once ranges do not overlap.
//
// # The delta is a correctness dependency, not a cache
//
// A false "this PAN is new" verdict costs a duplicate token, so the structure
// must be complete, including mappings assigned seconds ago. Losing the delta
// without a rebuild does not degrade performance, it silently re-tokenizes
// known PANs.
package shard

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
)

// RecordLen is the on-disk width of one mapping: pan_hmac then token. This is
// the "20 bytes per row" in section 3.
const RecordLen = index.Len + token.Len

// SparseStride is how often a key is copied into the in-memory sparse index.
//
// Section 8 specifies every 1024th key, giving roughly 10 MB across 500M rows —
// 488K entries at 12 bytes each. Binary searching that in RAM costs no page
// faults, and narrows the search to a 20 KB span of the mapping.
const SparseStride = 1024

// HeaderLen is the fixed header size. The data region starts here.
const HeaderLen = 64

var magic = [8]byte{'T', 'O', 'K', 'S', 'H', 'R', 'D', 0x01}

// FormatVersion is bumped whenever the layout changes. Shards are derived from
// Postgres and rebuildable in about 20 minutes, so a version bump is a rebuild
// rather than a migration.
const FormatVersion = 1

var (
	ErrBadMagic    = errors.New("shard: not a shard file")
	ErrBadVersion  = errors.New("shard: unsupported format version")
	ErrCorrupt     = errors.New("shard: file is corrupt or truncated")
	ErrUnsorted    = errors.New("shard: records must be appended in ascending key order")
	ErrOutOfRange  = errors.New("shard: key does not belong to this partition")
	ErrClosed      = errors.New("shard: reader is closed")
	ErrPartitioned = errors.New("shard: partition layout does not match")
)

// header is the on-disk header, laid out explicitly rather than through
// encoding/binary struct tags so the byte offsets are readable.
//
//	 0..8   magic
//	 8..12  format version
//	12..16  partition index
//	16..20  total partitions
//	20..24  key length, so a change to pan_hmac truncation is detected
//	24..28  token length
//	28..36  record count
//	36..44  watermark: the highest token_id folded into this shard
//	44..52  byte offset of the sparse index
//	52..56  sparse stride
//	56..64  reserved
type header struct {
	Version      uint32
	Partition    uint32
	Partitions   uint32
	KeyLen       uint32
	TokenLen     uint32
	Count        uint64
	Watermark    int64
	SparseOffset uint64
	SparseStride uint32
}

func (h header) marshal() []byte {
	b := make([]byte, HeaderLen)
	copy(b[0:8], magic[:])
	binary.LittleEndian.PutUint32(b[8:12], h.Version)
	binary.LittleEndian.PutUint32(b[12:16], h.Partition)
	binary.LittleEndian.PutUint32(b[16:20], h.Partitions)
	binary.LittleEndian.PutUint32(b[20:24], h.KeyLen)
	binary.LittleEndian.PutUint32(b[24:28], h.TokenLen)
	binary.LittleEndian.PutUint64(b[28:36], h.Count)
	binary.LittleEndian.PutUint64(b[36:44], uint64(h.Watermark)) // #nosec G115 -- reinterprets the same 64 bits as the format defines (two's complement)
	binary.LittleEndian.PutUint64(b[44:52], h.SparseOffset)
	binary.LittleEndian.PutUint32(b[52:56], h.SparseStride)
	return b
}

func parseHeader(b []byte) (header, error) {
	var h header
	if len(b) < HeaderLen {
		return h, ErrCorrupt
	}
	for i := range magic {
		if b[i] != magic[i] {
			return h, ErrBadMagic
		}
	}

	h.Version = binary.LittleEndian.Uint32(b[8:12])
	if h.Version != FormatVersion {
		return h, fmt.Errorf("%w: file is v%d, this build reads v%d",
			ErrBadVersion, h.Version, FormatVersion)
	}

	h.Partition = binary.LittleEndian.Uint32(b[12:16])
	h.Partitions = binary.LittleEndian.Uint32(b[16:20])
	h.KeyLen = binary.LittleEndian.Uint32(b[20:24])
	h.TokenLen = binary.LittleEndian.Uint32(b[24:28])
	h.Count = binary.LittleEndian.Uint64(b[28:36])
	h.Watermark = int64(binary.LittleEndian.Uint64(b[36:44])) // #nosec G115 -- reinterprets the same 64 bits as the format defines (two's complement)
	h.SparseOffset = binary.LittleEndian.Uint64(b[44:52])
	h.SparseStride = binary.LittleEndian.Uint32(b[52:56])

	// A shard built against a different pan_hmac truncation would still parse
	// and would still look sorted. It would simply never match anything.
	if h.KeyLen != index.Len || h.TokenLen != token.Len {
		return h, fmt.Errorf("%w: file has %d-byte keys and %d-byte tokens, "+
			"this build uses %d and %d", ErrCorrupt, h.KeyLen, h.TokenLen,
			index.Len, token.Len)
	}
	if h.Partitions == 0 || h.Partition >= h.Partitions {
		return h, fmt.Errorf("%w: partition %d of %d",
			ErrCorrupt, h.Partition, h.Partitions)
	}
	if h.SparseStride == 0 {
		return h, fmt.Errorf("%w: sparse stride is zero", ErrCorrupt)
	}
	return h, nil
}

func sparseCount(records uint64, stride uint32) uint64 {
	if records == 0 {
		return 0
	}
	return (records + uint64(stride) - 1) / uint64(stride)
}

// record decodes the i-th record from a data region.
func record(data []byte, i int) (index.Key, token.Token) {
	var k index.Key
	var t token.Token
	off := i * RecordLen
	copy(k[:], data[off:off+index.Len])
	copy(t[:], data[off+index.Len:off+RecordLen])
	return k, t
}

// recordKey decodes only the key, which is all the search paths need.
func recordKey(data []byte, i int) index.Key {
	var k index.Key
	copy(k[:], data[i*RecordLen:])
	return k
}
