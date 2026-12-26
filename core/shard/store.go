package shard

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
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
	// genMu guards shards. Lookups hold it shared across the delta check and
	// the shard check, so a compaction's swap — new readers in, frozen delta
	// generation out — is atomic with respect to every lookup: each one sees
	// the old generation with its frozen entries or the new one without them,
	// never the new delta with the old shards.
	genMu  sync.RWMutex
	shards []*Reader // indexed by partition; nil where no shard exists yet

	partitions int
	delta      *Delta

	// assignMu is the assignment guard. Every batch holds it shared from its
	// first lookup to its delta merge (AssignGuard); a compaction holds it
	// exclusively for the instant it freezes the delta. See AssignGuard.
	assignMu sync.RWMutex

	// compactMu serialises compactions.
	compactMu sync.Mutex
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
	return filepath.Join(dir, ShardName(partition, partitions))
}

// ShardName is that name without the directory.
func ShardName(partition, partitions int) string {
	return fmt.Sprintf("shard-%03d-of-%03d.dat", partition, partitions)
}

// Partitions reports the partition count the store is built for.
func (s *Store) Partitions() int { return s.partitions }

// Delta returns the store's delta.
func (s *Store) Delta() *Delta { return s.delta }

// MissingPartitions lists partitions with no shard file. Empty on a healthy
// store; non-empty after a fresh install, or after a compaction that failed
// partway.
func (s *Store) MissingPartitions() []int {
	s.genMu.RLock()
	defer s.genMu.RUnlock()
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
	s.genMu.RLock()
	defer s.genMu.RUnlock()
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

	s.genMu.RLock()
	defer s.genMu.RUnlock()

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
	s.genMu.Lock()
	defer s.genMu.Unlock()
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

// AssignGuard is held by every batch from its first lookup to its delta merge.
// It returns the release function.
//
// It exists for compaction. token_ids come from a Postgres sequence, and
// concurrent batches commit them out of order: batch A can hold token_id 100
// committed but not yet merged while batch B has merged 200. A compaction
// that froze the delta at that instant would record watermark 200, and A's
// mapping would be in neither the new shards nor — after a restart, which
// rebuilds only above the watermark — the delta. That is a lost mapping, and
// the card's next appearance mints a second token.
//
// Holding the guard shared costs a batch nothing. A compaction takes it
// exclusively only for the O(1) freeze, so it waits for batches in flight to
// finish and holds new ones back for no longer than the swap of two maps.
//
// Lookups that assign nothing (Lookup, the API's read path) need no guard.
func (s *Store) AssignGuard() (release func()) {
	s.assignMu.RLock()
	return s.assignMu.RUnlock // nosemgrep: trailofbits.go.missing-runlock-on-rwmutex.missing-runlock-on-rwmutex -- AssignGuard returns RUnlock as the caller's release function by design
}

// WatermarkRecorder persists a completed compaction's watermark. pgstore.Store
// satisfies it; core holds no database driver.
type WatermarkRecorder interface {
	AdvanceWatermark(ctx context.Context, w int64) error
}

// CompactAndRecord is the whole compaction sequence, in the order the
// watermark contract requires:
//
//  1. Compact: write the new generation, rename it into place, reopen the
//     store's shards from it.
//  2. Record the new watermark in the system of record.
//
// Never the other way round. A watermark recorded ahead of the shards makes
// the next restart rebuild the delta from above rows that were never
// compacted, and those mappings vanish. A watermark left behind — step 2
// failing after step 1 — costs only a longer rebuild: the rows between the two
// are in the shards and are replayed into the delta as well, which is
// harmless.
//
// Returns the new watermark, or the current one when the delta was empty and
// there was nothing to compact.
func (s *Store) CompactAndRecord(ctx context.Context, dir string, rec WatermarkRecorder) (int64, error) {
	before := s.delta.Watermark()
	w, err := s.Compact(dir)
	if err != nil {
		return 0, err
	}
	if w <= before {
		return w, nil
	}
	if err := rec.AdvanceWatermark(ctx, w); err != nil {
		return w, fmt.Errorf("shard: compacted to watermark %d and reopened, "+
			"but recording it failed (the next restart replays more rows, nothing is lost): %w", w, err)
	}
	return w, nil
}

// Compact folds the delta into a new generation of shards in dir, swaps the
// store onto it, and returns the watermark the caller must then record in
// Postgres (CompactAndRecord does both).
//
// The sequence:
//
//  1. Freeze the delta under the assignment guard: the entries to compact and
//     their high-water mark are taken together, and anything merged from
//     here on lands in a fresh live map that the compaction does not touch.
//  2. Write every partition to path+".new", merging the old shard with the
//     frozen entries.
//  3. Take the directory (LockGeneration), and give up if a rotation has it or
//     has put another generation there (ErrReplaced). Then rename each .new over
//     its shard, keeping a hard link to the old file as
//     path+".old" until the whole set has moved.
//  4. Open readers on the new files, then — under the store's generation lock
//     — swap them in and drop the frozen generation from the delta, advancing
//     its in-memory watermark.
//
// Any failure before step 4 completes removes the .new files, restores every
// shard already renamed from its .old link, and folds the frozen entries back
// into the delta: the previous generation keeps serving and nothing is lost.
// Lookups are complete throughout, because the frozen generation stays
// visible until the readers that contain it are in place.
//
// dir is normally the directory the store was opened from. It may be another,
// in which case the store simply serves from there afterwards.
func (s *Store) Compact(dir string) (newWatermark int64, err error) {
	s.compactMu.Lock()
	defer s.compactMu.Unlock()

	// Step 1.
	s.assignMu.Lock()
	entries, highWater, ferr := s.delta.freeze()
	s.assignMu.Unlock()
	if ferr != nil {
		return 0, ferr
	}
	if afterFreeze != nil {
		afterFreeze()
	}
	committed := false
	defer func() {
		if !committed {
			s.delta.abortFreeze()
		}
	}()
	if len(entries) == 0 {
		return s.delta.Watermark(), nil
	}
	newWatermark = highWater

	// Bucket by partition. Partitions are contiguous key ranges and the
	// entries are sorted, so each bucket is a sub-slice — no second copy of
	// what may be tens of millions of entries.
	buckets := make([][]Entry, s.partitions)
	for i := 0; i < len(entries); {
		p := entries[i].Key.Partition(s.partitions)
		j := i + 1
		for j < len(entries) && entries[j].Key.Partition(s.partitions) == p {
			j++
		}
		buckets[p] = entries[i:j]
		i = j
	}

	// Step 2. Only compactions replace s.shards, and compactMu excludes other
	// compactions, so the old readers are stable here; the read lock is held
	// for the merge so that Close cannot unmap them underneath it.
	paths := make([]string, s.partitions)
	written := make([]string, 0, s.partitions)
	defer func() {
		for _, p := range written {
			os.Remove(p) // .new files; a no-op once renamed
		}
	}()
	for p := range paths {
		paths[p] = ShardPath(dir, p, s.partitions)
	}
	// Asked first so as not to write a generation for nothing, and again under
	// the lock.
	if err := replaced(s.shards, paths); err != nil {
		return 0, err
	}
	writeAll := func() error {
		s.genMu.RLock()
		defer s.genMu.RUnlock()
		for p := 0; p < s.partitions; p++ {
			tmpPath := paths[p] + ".new"

			w, err := Create(tmpPath, CreateOptions{
				Partition:  p,
				Partitions: s.partitions,
				Watermark:  newWatermark,
			})
			if err != nil {
				return err
			}
			written = append(written, tmpPath)

			if err := mergePartitionInto(w, s.shards[p], buckets[p]); err != nil {
				w.Abort()
				return err
			}
			if err := w.Close(); err != nil {
				return err
			}
		}
		return nil
	}
	if err := writeAll(); err != nil {
		return 0, err
	}

	// Step 3. Not waited for: a rotation that has the directory is about to
	// replace what this would write, and the caller may be a stop.
	release, err := lockDir(dir, false)
	if err != nil {
		return 0, err
	}
	defer release()
	if err := CheckSettled(dir); err != nil {
		return 0, err
	}
	if err := replaced(s.shards, paths); err != nil {
		return 0, err
	}
	if err := renameGeneration(paths); err != nil {
		return 0, err
	}
	// From here a failure must put the old files back.
	restore := true
	defer func() {
		if restore {
			restoreGeneration(paths)
		} else {
			for _, p := range paths {
				os.Remove(p + ".old")
			}
		}
	}()

	// Step 4.
	readers := make([]*Reader, s.partitions)
	for p, path := range paths {
		r, oerr := Open(path)
		if oerr != nil {
			for _, opened := range readers[:p] {
				opened.Close()
			}
			return 0, fmt.Errorf("shard: reopening compacted %s: %w", path, oerr)
		}
		readers[p] = r
	}

	s.genMu.Lock()
	replaced := s.shards
	s.shards = readers
	s.delta.commitFreeze()
	s.genMu.Unlock()
	committed = true
	restore = false

	// Nothing can hold the old readers now: every lookup that used them held
	// genMu shared, and the swap waited for all of them.
	for _, r := range replaced {
		if r != nil {
			r.Close()
		}
	}
	return newWatermark, nil
}

// afterFreeze, when set by a test, runs between the freeze and the writes, so
// a test can merge into the delta at the one moment that matters.
var afterFreeze func()

// renameGeneration moves each path+".new" over path, keeping the old file as
// path+".old". On failure it puts back whatever it had already moved.
func renameGeneration(paths []string) error {
	for i, path := range paths {
		os.Remove(path + ".old") // a leftover from a crashed compaction
		if err := os.Link(path, path+".old"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			restoreGeneration(paths[:i])
			return fmt.Errorf("shard: keeping %s during compaction: %w", path, err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			os.Remove(path + ".old")
			restoreGeneration(paths[:i])
			return fmt.Errorf("shard: renaming the compacted %s into place: %w", path, err)
		}
	}
	return nil
}

// restoreGeneration undoes renameGeneration: each path gets its .old file back,
// or is removed if there was no old file. Best effort — it runs on a path that
// is already failing, and the in-process store is still serving the old
// generation from its mapped readers whatever happens on disk.
func restoreGeneration(paths []string) {
	for _, path := range paths {
		if _, err := os.Stat(path + ".old"); err == nil {
			os.Rename(path+".old", path)
		} else {
			os.Remove(path)
		}
	}
}

// mergePartitionInto writes the union of an existing shard (nil for none) and
// the delta's slice for that partition, in key order.
func mergePartitionInto(w *Writer, old *Reader, fresh []Entry) error {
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
