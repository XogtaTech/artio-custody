package rotatesvc

import (
	"fmt"
	"slices"
	"sync"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/shard"
	"github.com/xogtatech/artio-custody/core/token"
)

// shardBuilder accumulates the v2 shard generation from the same crypto pass
// that loads Postgres.
//
// Section 10.1 step A4: "From that single pass, emit both the Postgres v2 load
// and the v2 shard sort input — avoids a second full read and halves temp
// space." Reading 500M rows twice is the thing being avoided; the crypto is
// cheap, the read is not.
//
// # Why this buffers in memory
//
// The whole v2 shard set is 20 bytes per row — 10 GB at 500M rows, against the
// 1 TB in section 11's hardware. Buffering it costs about 1% of memory and
// removes a temp-file stage entirely, which is a better trade than an external
// sort on a box with this much headroom.
//
// It is bounded and predictable rather than open-ended: the size is exactly
// rows × 20 bytes and nothing else accumulates. If a future corpus makes that
// uncomfortable, the fix is a spill-to-disk merge here, not a second pass.
type shardBuilder struct {
	dir        *shard.Dir // open for as long as the pass takes
	partitions int
	watermark  int64

	mu      sync.Mutex
	buckets [][]shard.Entry

	written []string
	done    bool
}

func newShardBuilder(dir string, partitions int, watermark int64) (*shardBuilder, error) {
	d, err := shard.MakeDir(dir)
	if err != nil {
		return nil, fmt.Errorf("rotatesvc: creating shard directory: %w", err)
	}
	return &shardBuilder{
		dir:        d,
		partitions: partitions,
		watermark:  watermark,
		buckets:    make([][]shard.Entry, partitions),
	}, nil
}

// add records one mapping. Safe for concurrent use across the crypto workers.
//
// Routing uses the same Partition function the schema bounds and the live
// lookup path use, so a key lands in the same partition here as it will when
// the service reads it back.
func (b *shardBuilder) add(k index.Key, t token.Token) {
	p := k.Partition(b.partitions)

	b.mu.Lock()
	b.buckets[p] = append(b.buckets[p], shard.Entry{Key: k, Token: t})
	b.mu.Unlock()
}

// count is how many mappings were added.
func (b *shardBuilder) count() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	var n int64
	for _, e := range b.buckets {
		n += int64(len(e))
	}
	return n
}

// finish sorts each partition and writes its shard.
//
// The files are written beside the live ones (nextSuffix), so the live generation
// keeps serving. The pointer flip in Phase B is what makes them visible, and it is an
// atomic swap of which files are mmap'd rather than a database operation.
func (b *shardBuilder) finish() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.done {
		return nil
	}
	// In the middle of a swap or a rollback the suffix these files get is on ones that
	// are still to be moved.
	release, err := b.dir.LockGeneration()
	if err != nil {
		return err
	}
	defer release()
	if err := b.dir.CheckSettled(); err != nil {
		return err
	}

	for p := 0; p < b.partitions; p++ {
		entries := b.buckets[p]
		slices.SortFunc(entries, func(x, y shard.Entry) int { return x.Key.Compare(y.Key) })

		name := shard.ShardName(p, b.partitions) + nextSuffix
		w, err := b.dir.Create(name, shard.CreateOptions{
			Partition:  p,
			Partitions: b.partitions,
			Watermark:  b.watermark,
		})
		if err != nil {
			return err
		}

		for _, e := range entries {
			if err := w.Append(e.Key, e.Token); err != nil {
				w.Abort()
				// Append rejects duplicate and out-of-range keys, which at
				// this point means the v2 index is not what it should be.
				// Section 10.1 makes that a hard stop.
				return fmt.Errorf("%w: partition %d: %v", ErrUniqueViolation, p, err)
			}
		}
		if err := w.Close(); err != nil {
			return err
		}

		b.written = append(b.written, name)
		b.buckets[p] = nil // release as we go
	}

	b.done = true
	return nil
}

// abort removes any partial output. Safe to defer alongside finish.
func (b *shardBuilder) abort() {
	b.mu.Lock()
	defer b.mu.Unlock()
	defer func() { _ = b.dir.Close() }()
	if b.done {
		return
	}
	for _, p := range b.written {
		_ = b.dir.Remove(p)
	}
	b.written = nil
	b.buckets = nil
}

// nextSuffix marks the generation a rotation builds. It is not the .new of a
// compaction: the tokenize service compacts whenever it stops, a rotation is
// long, and one name for both had the service write the old generation over the
// new one and rename it away.
const nextSuffix = ".v2"

// oldSuffix is on the shards a swap set aside.
const oldSuffix = ".v1"

// rename is a variable for the test, which stops a change at every one.
var rename = func(d *shard.Dir, from, to string) error { return d.Rename(from, to) }

// PromoteShards renames the new generation into place. The caller holds
// shard.LockGeneration until the tables are renamed as well, or this is undone, and
// has asked Swapped: only the tables say which generation the files should be of.
//
// Section 10.1 step B4: "Shard pointer first — that is an atomic swap of which
// files are mmap'd, no database lock." The rename happens before the Postgres
// swap because it is the cheaper half to reverse.
//
// done says that the tables are of that generation already, so that a partition with
// its live file alone has been moved, and the one before dropped.
func PromoteShards(dir *shard.Dir, partitions int, done bool) error {
	return moveShards(dir, partitions, nextSuffix, oldSuffix, done)
}

// RollbackShards puts the v1 generation back.
//
// Section 10.1's abort criteria: "Smoke test failure — flip pointer back,
// rename back." This is that flip, under the same lock.
func RollbackShards(dir *shard.Dir, partitions int, done bool) error {
	return moveShards(dir, partitions, oldSuffix, nextSuffix, done)
}

// moveShards makes the generation under one suffix live, and keeps the live one under
// the other. It finishes a move, either way, that was killed: a partition whose file
// has the other suffix already, and none with the first, has been moved. The caller
// calls shard.Settled when the tables are of the same generation.
func moveShards(dir *shard.Dir, partitions int, from, aside string, done bool) error {
	// The whole generation has to be there before any of it moves. A shard set of two
	// answers "not found" for the cards of the other one rather than raising an error.
	has := func(name string) (there [3]bool, err error) {
		for i, suffix := range []string{"", from, aside} {
			if there[i], err = dir.Has(name + suffix); err != nil {
				return there, fmt.Errorf("rotatesvc: %w", err)
			}
		}
		return there, nil
	}
	for p := range partitions {
		name := shard.ShardName(p, partitions)
		there, err := has(name)
		if err != nil {
			return fmt.Errorf("%w. This run has moved nothing", err)
		}
		live, next, was := there[0], there[1], there[2]
		if live && next && was {
			return fmt.Errorf("rotatesvc: %s is there in three generations (%s and %s beside it), and moving one would write over another; "+
				"this run has moved nothing", name, from, aside)
		}
		if !next && !(live && (done || was)) {
			return fmt.Errorf("rotatesvc: %s is missing, so the shards were left as they are; "+
				"it would need a rebuild from Postgres", name+from)
		}
	}
	if err := dir.MarkMoving(); err != nil {
		return fmt.Errorf("rotatesvc: %w", err)
	}
	for p := range partitions {
		name := shard.ShardName(p, partitions)
		there, err := has(name)
		if err != nil {
			return fmt.Errorf("%w. The shards before number %d are moved, and that one and the ones after it are not: see to it, and run this again", err, p)
		}
		if !there[1] {
			continue
		}
		if there[0] {
			if err := rename(dir, name, name+aside); err != nil {
				return fmt.Errorf("rotatesvc: setting aside shard %d: %w", p, err)
			}
		}
		if err := rename(dir, name+from, name); err != nil {
			return fmt.Errorf("rotatesvc: moving shard %d into place: %w", p, err)
		}
	}
	return nil
}

// DropRetainedShards removes the retained v1 generation.
//
// Section 10.1 step C1, after the smoke test passes. It frees 10 GB, and the
// files are rebuildable from Postgres in about 20 minutes if that turns out to
// have been premature.
func DropRetainedShards(dir *shard.Dir, partitions int) error {
	return dropShards(dir, partitions, oldSuffix)
}

// DropNextShards removes what a build wrote, for a rotation that is abandoned.
func DropNextShards(dir *shard.Dir, partitions int) error {
	return dropShards(dir, partitions, nextSuffix)
}

func dropShards(dir *shard.Dir, partitions int, suffix string) error {
	for p := range partitions {
		if err := dir.Remove(shard.ShardName(p, partitions) + suffix); err != nil {
			return fmt.Errorf("rotatesvc: dropping shard %d%s: %w", p, suffix, err)
		}
	}
	return nil
}
