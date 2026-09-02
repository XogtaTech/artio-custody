package shard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/xogtatech/snook-custody/core/index"
	"github.com/xogtatech/snook-custody/core/token"
)

// Store is the complete lookup structure: the shards plus the delta.
//
// Completeness is the whole point. Section 8:
//
//	shards (up to watermark W)  ∪  delta (everything after W)
//
// Anything that answers "not found" from only one half will hand out a second
// token for a card that already has one.
//
// Safe for concurrent use.
type Store struct {
	shards     []*Reader // indexed by partition; nil where no shard exists yet
	partitions int
	delta      *Delta
}

// NewStore assembles a Store from open readers and a delta.
//
// Every reader must agree on the partition count, and no two may cover the same
// partition — otherwise routing sends a key to one of them and the other holds
// mappings nothing will ever find.
func NewStore(readers []*Reader, delta *Delta) (*Store, error) {
	if delta == nil {
		return nil, errors.New("shard: store needs a delta; a nil delta is not an empty one")
	}
	if len(readers) == 0 {
		return nil, errors.New("shard: store needs at least one shard")
	}

	partitions := 0
	for _, r := range readers {
		_, n := r.Partition()
		if partitions == 0 {
			partitions = n
		} else if n != partitions {
			return nil, fmt.Errorf("%w: %s covers %d partitions, an earlier shard covers %d",
				ErrPartitioned, r.Path(), n, partitions)
		}
	}

	shards := make([]*Reader, partitions)
	for _, r := range readers {
		p, _ := r.Partition()
		if shards[p] != nil {
			return nil, fmt.Errorf("%w: %s and %s both cover partition %d",
				ErrPartitioned, shards[p].Path(), r.Path(), p)
		}
		shards[p] = r
	}

	// A missing partition is not an error — a fresh system has no shards at
	// all, and everything resolves from the delta. It is worth reporting,
	// because after a compaction it means a shard failed to be written.
	return &Store{shards: shards, partitions: partitions, delta: delta}, nil
}

// OpenStore opens every shard in dir matching the standard naming and pairs
// them with delta.
func OpenStore(dir string, delta *Delta) (*Store, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "shard-*.dat"))
	if err != nil {
		return nil, fmt.Errorf("shard: scanning %s: %w", dir, err)
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("shard: no shards in %s", dir)
	}
	slices.Sort(paths)

	readers := make([]*Reader, 0, len(paths))
	for _, p := range paths {
		r, err := Open(p)
		if err != nil {
			for _, opened := range readers {
				opened.Close()
			}
			return nil, err
		}
		readers = append(readers, r)
	}

	s, err := NewStore(readers, delta)
	if err != nil {
		for _, r := range readers {
			r.Close()
		}
		return nil, err
	}
	return s, nil
}

// ShardPath returns the conventional filename for a partition.
func ShardPath(dir string, partition, partitions int) string {
	return filepath.Join(dir, fmt.Sprintf("shard-%03d-of-%03d.dat", partition, partitions))
}

// Partitions reports the partition count the store is built for.
func (s *Store) Partitions() int { return s.partitions }

// Delta returns the store's delta.
func (s *Store) Delta() *Delta { return s.delta }

// MissingPartitions lists partitions with no shard file. Empty on a healthy
// store; non-empty after a fresh install, or after a compaction that failed
// partway.
func (s *Store) MissingPartitions() []int {
	var missing []int
	for i, r := range s.shards {
		if r == nil {
			missing = append(missing, i)
		}
	}
	return missing
}

// Lookup resolves a key against the shards and the delta.
//
// The delta is checked first. Both halves would return the same token for a key
// present in both — which happens only during compaction — but checking the
// in-memory map first avoids a page touch for the most recently assigned keys,
// which are also the ones most likely to be looked up again.
func (s *Store) Lookup(k index.Key) (token.Token, bool) {
	if t, ok := s.delta.Get(k); ok {
		return t, true
	}
	if r := s.shards[k.Partition(s.partitions)]; r != nil {
		return r.Lookup(k)
	}
	return token.Zero, false
}

// MergeScanPartition resolves a sorted batch belonging to one partition.
//
// This is the file path from section 5. The caller has already bucketed the
// batch by partition — section 11's "partition, then sort", which gives both
// parallelism and correctly ordered output for free, because shards are
// non-overlapping hash ranges.
//
// hit is called for every key that resolves, against the shard and the delta
// together. Keys not reported are genuinely new and need assignment.
func (s *Store) MergeScanPartition(partition int, keys []index.Key, hit func(i int, tok token.Token)) error {
	if partition < 0 || partition >= s.partitions {
		return fmt.Errorf("shard: partition %d is outside 0..%d",
			partition, s.partitions-1)
	}

	resolved := make([]bool, len(keys))

	if r := s.shards[partition]; r != nil {
		err := r.MergeScan(keys, func(i int, tok token.Token) {
			resolved[i] = true
			hit(i, tok)
		})
		if err != nil {
			return err
		}
	}

	// The delta covers everything assigned since the last compaction, so a key
	// the shard missed may still be known. Skipping this is exactly the false
	// "new PAN" the design warns about.
	for i, k := range keys {
		if resolved[i] {
			continue
		}
		if t, ok := s.delta.Get(k); ok {
			hit(i, t)
		}
	}
	return nil
}

// Close unmaps every shard. The delta is left alone — it is memory, and the
// caller may still need to compact it.
func (s *Store) Close() error {
	var firstErr error
	for _, r := range s.shards {
		if r == nil {
			continue
		}
		if err := r.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Compact folds the delta into a new generation of shards in dir and returns
// the watermark the caller should record once the swap is complete.
//
// The new shards are written beside the old ones and only become visible on
// rename, so a failure partway leaves the previous generation serving. The
// caller is responsible for reopening the store and advancing the watermark in
// Postgres — in that order, because a watermark ahead of the shards means the
// rebuilt delta skips rows that were never compacted.
func (s *Store) Compact(dir string) (newWatermark int64, err error) {
	entries := s.delta.Snapshot()
	newWatermark = s.delta.Highest()

	// Bucket by partition. Snapshot is already sorted, so each bucket comes
	// out sorted too — the "partition, then sort" pattern in reverse.
	buckets := make([][]Entry, s.partitions)
	for _, e := range entries {
		p := e.Key.Partition(s.partitions)
		buckets[p] = append(buckets[p], e)
	}

	written := make([]string, 0, s.partitions)
	defer func() {
		if err != nil {
			for _, p := range written {
				os.Remove(p)
			}
		}
	}()

	for p := 0; p < s.partitions; p++ {
		path := ShardPath(dir, p, s.partitions)
		tmpPath := path + ".new"

		w, cerr := Create(tmpPath, CreateOptions{
			Partition:  p,
			Partitions: s.partitions,
			Watermark:  newWatermark,
		})
		if cerr != nil {
			return 0, cerr
		}

		if merr := s.mergePartition(w, p, buckets[p]); merr != nil {
			w.Abort()
			return 0, merr
		}
		if cerr := w.Close(); cerr != nil {
			return 0, cerr
		}
		written = append(written, tmpPath)
	}
	return newWatermark, nil
}

// mergePartition writes the union of an existing shard and the delta's slice
// for that partition, in key order.
func (s *Store) mergePartition(w *Writer, partition int, fresh []Entry) error {
	old := s.shards[partition]
	oldLen := 0
	if old != nil {
		oldLen = old.Len()
	}

	i, j := 0, 0
	for i < oldLen || j < len(fresh) {
		switch {
		case j >= len(fresh):
			k, t := old.At(i)
			if err := w.Append(k, t); err != nil {
				return err
			}
			i++
		case i >= oldLen:
			if err := w.Append(fresh[j].Key, fresh[j].Token); err != nil {
				return err
			}
			j++
		default:
			k, t := old.At(i)
			switch k.Compare(fresh[j].Key) {
			case -1:
				if err := w.Append(k, t); err != nil {
					return err
				}
				i++
			case 1:
				if err := w.Append(fresh[j].Key, fresh[j].Token); err != nil {
					return err
				}
				j++
			default:
				// Present in both. That is normal — the delta still holds
				// mappings from before the last compaction started. It is only
				// a problem if the tokens disagree, which would mean one PAN
				// with two tokens.
				if t != fresh[j].Token {
					return fmt.Errorf("shard: key %v is %v in the shard and %v in the delta",
						k, t, fresh[j].Token)
				}
				if err := w.Append(k, t); err != nil {
					return err
				}
				i++
				j++
			}
		}
	}
	return nil
}

// sortEntries orders entries by key. Kept here rather than inlined so the
// comparison used for compaction is visibly the same one the shard files and
// Postgres's bytea collation use.
func sortEntries(e []Entry) {
	slices.SortFunc(e, func(a, b Entry) int { return a.Key.Compare(b.Key) })
}
