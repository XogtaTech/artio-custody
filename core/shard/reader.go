package shard

import (
	"fmt"
	"os"
	"sort"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
)

// Reader is a read-only view of one shard file.
//
// Safe for concurrent use: nothing here mutates state after Open. Section 11
// puts one worker on each hash range, and the API path shares readers across
// every request.
type Reader struct {
	path   string
	file   os.FileInfo // which file path was when it was opened
	mapped []byte
	hdr    header

	// data and sparse are subslices of mapped. Holding the sparse keys as a
	// subslice rather than copying them to the heap keeps the collector out of
	// the structure entirely, which is the point of mmap here.
	data   []byte
	sparse []byte

	count  int
	closed bool
}

// Open maps a shard file and validates its geometry.
func Open(path string) (*Reader, error) {
	f, err := os.Open(path) // #nosec G304 -- ShardPath under the store's configured shard directory (store.go); the name is built, not taken from input
	if err != nil {
		return nil, fmt.Errorf("shard: open %s: %w", path, err)
	}
	// The mapping outlives the descriptor, which is what mmap semantics allow
	// and what keeps the process's open file count independent of shard count.
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("shard: stat %s: %w", path, err)
	}
	mapped, err := mapFile(f)
	if err != nil {
		return nil, err
	}

	hdr, err := parseHeader(mapped)
	if err != nil {
		unmapFile(mapped)
		return nil, fmt.Errorf("shard: %s: %w", path, err)
	}

	// A truncated shard is worse than a missing one: it answers "not found"
	// for everything past the truncation, and a false "new PAN" costs a
	// duplicate token rather than an error.
	dataEnd, sparseEnd, ok := geometry(hdr, uint64(len(mapped)))
	if !ok || hdr.SparseOffset != dataEnd {
		unmapFile(mapped)
		return nil, fmt.Errorf("shard: %s: %w: %d bytes for %d records, want %d",
			path, ErrCorrupt, len(mapped), hdr.Count, sparseEnd)
	}

	return &Reader{
		path:   path,
		file:   info,
		mapped: mapped,
		hdr:    hdr,
		data:   mapped[HeaderLen:dataEnd],
		sparse: mapped[dataEnd:sparseEnd],
		count:  int(hdr.Count), // #nosec G115 -- geometry bounds Count by the file size over RecordLen
	}, nil
}

// geometry returns where the data and sparse regions end in a file of size
// bytes, and false when the header's record count does not fit in it. The
// count and stride come from the file, so each bound is checked by division
// before anything is multiplied: a crafted count must not wrap the sum past
// the check and leave a slice that panics.
func geometry(hdr header, size uint64) (dataEnd, sparseEnd uint64, ok bool) {
	if size < HeaderLen || hdr.Count > (size-HeaderLen)/RecordLen {
		return 0, 0, false
	}
	dataEnd = HeaderLen + hdr.Count*RecordLen // at most size
	sparse := sparseCount(hdr.Count, hdr.SparseStride)
	if sparse > (size-dataEnd)/index.Len {
		return dataEnd, 0, false
	}
	return dataEnd, dataEnd + sparse*index.Len, true
}

// Path returns the file this reader was opened from.
func (r *Reader) Path() string { return r.path }

// Len is the number of mappings in the shard.
func (r *Reader) Len() int { return r.count }

// Partition reports which hash range this shard covers, and of how many.
func (r *Reader) Partition() (int, int) {
	return int(r.hdr.Partition), int(r.hdr.Partitions)
}

// Watermark is the highest token_id folded into this shard. Everything above it
// must come from the delta.
func (r *Reader) Watermark() int64 { return r.hdr.Watermark }

// At returns the i-th mapping in key order.
func (r *Reader) At(i int) (index.Key, token.Token) {
	return record(r.data, i)
}

// Lookup returns the token for k.
//
// Two steps, as section 8 describes. The sparse index is searched in memory and
// costs no page faults; that narrows the search to one stride — 20 KB of the
// mapping — and the second search touches only those pages.
func (r *Reader) Lookup(k index.Key) (token.Token, bool) {
	lo, hi := r.strideBounds(k)

	// Binary search within the stride.
	i := lo + sort.Search(hi-lo, func(j int) bool {
		return recordKey(r.data, lo+j).Compare(k) >= 0
	})
	if i < hi {
		found, tok := record(r.data, i)
		if found == k {
			return tok, true
		}
	}
	return token.Zero, false
}

// strideBounds narrows k to the half-open record range [lo, hi) that could
// contain it, using the in-memory sparse index.
func (r *Reader) strideBounds(k index.Key) (lo, hi int) {
	n := len(r.sparse) / index.Len
	if n == 0 {
		return 0, r.count
	}

	// Largest s with sparse[s] <= k. sort.Search finds the first strictly
	// greater entry, so step back one.
	s := sort.Search(n, func(j int) bool {
		var sk index.Key
		copy(sk[:], r.sparse[j*index.Len:])
		return sk.Compare(k) > 0
	})
	if s == 0 {
		// k sorts before the first key in the shard.
		return 0, min(int(r.hdr.SparseStride), r.count)
	}
	s--

	lo = s * int(r.hdr.SparseStride)
	hi = min(lo+int(r.hdr.SparseStride), r.count)
	return lo, hi
}

// MergeScan resolves a sorted batch of keys against the shard in one pass.
//
// This is the dominant path from section 5. No random-access index is needed:
// sort the batch, merge-scan the shard, and memory is O(batch) rather than
// O(corpus). hit is called for every key that resolves, with its position in
// keys, so the caller can fan the token back out to every occurrence.
//
// keys must be sorted ascending. Duplicates are permitted and each is reported,
// though the batch path deduplicates before calling this.
func (r *Reader) MergeScan(keys []index.Key, hit func(i int, tok token.Token)) error {
	for i := 1; i < len(keys); i++ {
		if keys[i].Compare(keys[i-1]) < 0 {
			return fmt.Errorf("%w: batch key %d precedes key %d", ErrUnsorted, i, i-1)
		}
	}

	pos := 0
	for i, k := range keys {
		// Galloping rather than a plain two-pointer walk. A 10M-row batch
		// against a 500M-row corpus is one batch key per 50 shard records, so
		// stepping one record at a time would spend the whole scan skipping.
		// Doubling then binary searching costs O(log gap) per key and
		// degenerates to the linear walk when the batch is dense.
		pos = gallop(r.data, r.count, pos, k)
		if pos >= r.count {
			// Every remaining key sorts above the shard's last record.
			return nil
		}
		if found, tok := record(r.data, pos); found == k {
			hit(i, tok)
		}
	}
	return nil
}

// gallop returns the first index at or after start whose key is >= k.
func gallop(data []byte, count, start int, k index.Key) int {
	if start >= count {
		return count
	}
	if recordKey(data, start).Compare(k) >= 0 {
		return start
	}

	// Expand the window until it overshoots.
	step := 1
	lo := start
	hi := start + 1
	for hi < count && recordKey(data, hi).Compare(k) < 0 {
		lo = hi
		step *= 2
		hi = start + step
	}
	if hi > count {
		hi = count
	}

	return lo + sort.Search(hi-lo, func(j int) bool {
		return recordKey(data, lo+j).Compare(k) >= 0
	})
}

// Close unmaps the shard. The Reader must not be used afterwards.
func (r *Reader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	mapped := r.mapped
	r.mapped, r.data, r.sparse = nil, nil, nil
	return unmapFile(mapped)
}

// Verify walks the whole shard and checks the invariants a reader assumes:
// keys strictly ascending, every key inside the partition range, no zero
// tokens.
//
// Open validates geometry only, because validating 500M records on every
// startup would defeat the "restart is instant" property mmap exists to give.
// This is for compaction and for the rotation verification gate in section
// 10.1, which is explicit that the failure mode there is silent.
func (r *Reader) Verify() error {
	lo := index.PartitionLowerBound(int(r.hdr.Partition), int(r.hdr.Partitions))
	var hi index.Key
	hasHi := r.hdr.Partition < r.hdr.Partitions-1
	if hasHi {
		hi = index.PartitionLowerBound(int(r.hdr.Partition)+1, int(r.hdr.Partitions))
	}

	var prev index.Key
	for i := 0; i < r.count; i++ {
		k, tok := record(r.data, i)

		if i > 0 {
			if c := k.Compare(prev); c < 0 {
				return fmt.Errorf("%w: record %d (%v) precedes record %d (%v)",
					ErrUnsorted, i, k, i-1, prev)
			} else if c == 0 {
				return fmt.Errorf("shard: duplicate key %v at record %d", k, i)
			}
		}
		if k.Compare(lo) < 0 || (hasHi && k.Compare(hi) >= 0) {
			return fmt.Errorf("%w: record %d (%v) is not in partition %d of %d",
				ErrOutOfRange, i, k, r.hdr.Partition, r.hdr.Partitions)
		}
		if tok.IsZero() {
			return fmt.Errorf("shard: record %d holds the reserved zero token", i)
		}
		prev = k
	}
	return nil
}
