package shard

import (
	"fmt"
	"sync"

	"github.com/xogtatech/snook-custody/core/index"
	"github.com/xogtatech/snook-custody/core/token"
)

// Delta holds every mapping assigned since the last compaction.
//
// Section 8 is emphatic that this is a correctness dependency and not a cache.
// The lookup structure is
//
//	shards (up to watermark W)  ∪  delta (everything after W)
//
// and it must be complete, including mappings assigned seconds ago. A false
// "this PAN is new" verdict does not cost a slow path, it costs a duplicate
// token — a second token for a card that already had one, which no constraint
// downstream will catch because both are perfectly valid rows.
//
// So the delta must be exactly reconstructible on restart. Rebuild does that
// from Postgres; TestDeltaSurvivesUncleanRestart is the test section 8 asks for.
type Delta struct {
	mu sync.RWMutex
	m  map[index.Key]token.Token

	// watermark is the highest token_id folded into the shards. The delta
	// covers everything strictly above it.
	watermark int64

	// highest is the highest token_id currently in the delta, which becomes
	// the next watermark after a compaction.
	highest int64
}

// NewDelta returns an empty delta covering token_ids above watermark.
func NewDelta(watermark int64) *Delta {
	return &Delta{
		m:         make(map[index.Key]token.Token),
		watermark: watermark,
		highest:   watermark,
	}
}

// Get returns the token for k if the delta holds it.
func (d *Delta) Get(k index.Key) (token.Token, bool) {
	d.mu.RLock()
	t, ok := d.m[k]
	d.mu.RUnlock()
	return t, ok
}

// Len reports how many mappings the delta holds.
func (d *Delta) Len() int {
	d.mu.RLock()
	n := len(d.m)
	d.mu.RUnlock()
	return n
}

// Watermark is the token_id boundary: shards hold everything at or below it,
// the delta everything above.
func (d *Delta) Watermark() int64 {
	d.mu.RLock()
	w := d.watermark
	d.mu.RUnlock()
	return w
}

// Highest is the largest token_id in the delta, or the watermark when empty.
// Compaction folds the delta into shards and then advances the watermark to
// this value.
func (d *Delta) Highest() int64 {
	d.mu.RLock()
	h := d.highest
	d.mu.RUnlock()
	return h
}

// Builder accumulates one worker's assignments without touching the shared
// delta.
//
// Section 11: "The delta should be per-worker, merged at batch end — not a
// shared structure under lock." At 5K/s of new PANs across 64 workers a shared
// map under a mutex is not a throughput problem so much as a contention point
// that scales the wrong way with the 128 threads the box has.
type Builder struct {
	entries []deltaEntry
	highest int64
}

type deltaEntry struct {
	tokenID int64
	key     index.Key
	token   token.Token
}

// NewBuilder returns a Builder sized for an expected number of assignments.
func NewBuilder(hint int) *Builder {
	return &Builder{entries: make([]deltaEntry, 0, hint)}
}

// Add records one assignment. No validation and no lock: this is the innermost
// loop of the assignment path.
func (b *Builder) Add(tokenID int64, k index.Key, t token.Token) {
	b.entries = append(b.entries, deltaEntry{tokenID, k, t})
	if tokenID > b.highest {
		b.highest = tokenID
	}
}

// Len reports how many assignments the builder holds.
func (b *Builder) Len() int { return len(b.entries) }

// Reset clears the builder for reuse across batches.
func (b *Builder) Reset() {
	b.entries = b.entries[:0]
	b.highest = 0
}

// Merge folds builders into the delta under a single lock acquisition.
//
// Called once at a batch boundary, after every insert has committed. Merging
// earlier would publish mappings that are not yet durable, and section 9 is
// explicit that nothing may be released before its mapping is durable on both
// sides.
func (d *Delta) Merge(builders ...*Builder) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, b := range builders {
		if b == nil {
			continue
		}
		for _, e := range b.entries {
			if e.tokenID <= d.watermark {
				return fmt.Errorf("shard: delta entry token_id %d is at or below "+
					"watermark %d — it should already be in a shard", e.tokenID, d.watermark)
			}
			if prev, dup := d.m[e.key]; dup && prev != e.token {
				// Two different tokens for one pan_hmac. Either the intra-batch
				// dedupe failed or two workers assigned the same new PAN
				// concurrently without going through ON CONFLICT.
				return fmt.Errorf("shard: key %v already maps to token %v, "+
					"cannot also map to %v", e.key, prev, e.token)
			}
			d.m[e.key] = e.token
			if e.tokenID > d.highest {
				d.highest = e.tokenID
			}
		}
	}
	return nil
}

// RowSource yields mappings from the system of record.
//
// core holds no database driver, so the Postgres implementation lives in the
// service module. The interface exists here because the reconstruction contract
// — "everything strictly above this token_id" — belongs with the delta it
// rebuilds, not with the query that happens to satisfy it.
type RowSource interface {
	// RowsAfter calls fn for every mapping with token_id strictly greater than
	// after. Order is not required. An error from fn aborts the scan.
	RowsAfter(after int64, fn func(tokenID int64, k index.Key, t token.Token) error) error
}

// Rebuild replaces the delta's contents from src, covering everything above
// watermark.
//
// This is what makes an unclean restart survivable. The delta is in memory and
// nothing persists it; on startup the service reads the watermark from
// Postgres and replays the tail. If that replay is skipped, or the watermark is
// ahead of what the shards actually contain, the system silently re-tokenizes
// PANs it already knows.
func (d *Delta) Rebuild(src RowSource, watermark int64) error {
	rebuilt := make(map[index.Key]token.Token)
	highest := watermark

	err := src.RowsAfter(watermark, func(tokenID int64, k index.Key, t token.Token) error {
		if tokenID <= watermark {
			return fmt.Errorf("shard: source yielded token_id %d at or below "+
				"watermark %d", tokenID, watermark)
		}
		if prev, dup := rebuilt[k]; dup && prev != t {
			return fmt.Errorf("shard: key %v maps to both %v and %v in the source",
				k, prev, t)
		}
		rebuilt[k] = t
		if tokenID > highest {
			highest = tokenID
		}
		return nil
	})
	if err != nil {
		// Leave the existing delta untouched. A partially rebuilt delta is
		// worse than a stale one: it looks complete and is not.
		return fmt.Errorf("shard: rebuilding delta above watermark %d: %w", watermark, err)
	}

	d.mu.Lock()
	d.m = rebuilt
	d.watermark = watermark
	d.highest = highest
	d.mu.Unlock()
	return nil
}

// Snapshot returns the delta's contents sorted by key, for compaction.
func (d *Delta) Snapshot() []Entry {
	d.mu.RLock()
	out := make([]Entry, 0, len(d.m))
	for k, t := range d.m {
		out = append(out, Entry{Key: k, Token: t})
	}
	d.mu.RUnlock()

	sortEntries(out)
	return out
}

// Entry is one mapping.
type Entry struct {
	Key   index.Key
	Token token.Token
}
