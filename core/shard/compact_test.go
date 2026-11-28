package shard

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
)

// recorder stands in for pgstore's AdvanceWatermark.
type recorder struct {
	mu    sync.Mutex
	calls []int64
	err   error
}

func (r *recorder) AdvanceWatermark(_ context.Context, w int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, w)
	return r.err
}

// compactFixture is a store over real shard files in dir, holding shardN
// mappings in the shards (watermark 100) and deltaN in the delta (ids 101..).
// all records every mapping with its token_id, for a rebuild source.
type compactFixture struct {
	dir   string
	store *Store
	all   map[index.Key]token.Token
	src   *mapSource
	next  int64
}

func newCompactFixture(t *testing.T, partitions, shardN, deltaN int) *compactFixture {
	t.Helper()
	f := &compactFixture{dir: t.TempDir(), all: map[index.Key]token.Token{}, src: &mapSource{}, next: 101}

	var readers []*Reader
	for p, bucket := range corpus(t, shardN, partitions) {
		r, err := Open(writeShard(t, f.dir, p, partitions, 100, bucket))
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, r)
		for _, e := range bucket {
			f.all[e.Key] = e.Token
		}
	}
	s, err := NewStore(readers, NewDelta(100))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f.store = s
	if err := s.Delta().Merge(f.builder(t, deltaN)); err != nil {
		t.Fatal(err)
	}
	return f
}

// builder makes n fresh assignments with increasing token_ids.
func (f *compactFixture) builder(t *testing.T, n int) *Builder {
	t.Helper()
	b := NewBuilder(n)
	for i := 0; i < n; i++ {
		var k index.Key
		rand.Read(k[:])
		tok, err := token.Generate()
		if err != nil {
			t.Fatal(err)
		}
		b.Add(f.next, k, tok)
		f.src.add(f.next, k, tok)
		f.all[k] = tok
		f.next++
	}
	return b
}

func (f *compactFixture) checkAll(t *testing.T, s *Store, what string) {
	t.Helper()
	for k, want := range f.all {
		got, ok := s.Lookup(k)
		if !ok || got != want {
			t.Fatalf("%s: key %v = (%v, %v), want (%v, true)", what, k, got, ok, want)
		}
	}
}

func leftovers(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	for _, pat := range []string{"*.new", "*.old", ".*.building"} {
		m, err := filepath.Glob(filepath.Join(dir, pat))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, m...)
	}
	return out
}

// The whole sequence in place: compact into the live directory, rename over
// the old shards, reopen, record the watermark — and every key must resolve
// from the live store, and from a fresh store opened on the directory as a
// restart would.
func TestCompactRenameReopenFindsEveryKey(t *testing.T) {
	const partitions = 4
	f := newCompactFixture(t, partitions, 3000, 900)
	rec := &recorder{}

	w, err := f.store.CompactAndRecord(context.Background(), f.dir, rec)
	if err != nil {
		t.Fatalf("CompactAndRecord: %v", err)
	}
	if want := f.next - 1; w != want {
		t.Fatalf("watermark = %d, want %d", w, want)
	}
	if len(rec.calls) != 1 || rec.calls[0] != w {
		t.Fatalf("recorded watermarks %v, want [%d]", rec.calls, w)
	}
	if n := f.store.Delta().Len(); n != 0 {
		t.Errorf("delta holds %d after compaction, want 0", n)
	}
	if got := f.store.Delta().Watermark(); got != w {
		t.Errorf("delta watermark = %d, want %d", got, w)
	}
	if l := leftovers(t, f.dir); len(l) != 0 {
		t.Errorf("compaction left files behind: %v", l)
	}

	// The live store is serving the new generation, from the shards alone.
	f.checkAll(t, f.store, "live store after compaction")
	for p := 0; p < partitions; p++ {
		f.store.genMu.RLock()
		r := f.store.shards[p]
		f.store.genMu.RUnlock()
		if r.Watermark() != w {
			t.Errorf("partition %d serves watermark %d, want %d", p, r.Watermark(), w)
		}
	}

	// A restart: open the directory, rebuild above the recorded watermark.
	delta := NewDelta(w)
	if err := delta.Rebuild(f.src, w); err != nil {
		t.Fatal(err)
	}
	if delta.Len() != 0 {
		t.Errorf("rebuild above the new watermark found %d rows, want 0", delta.Len())
	}
	restarted, err := OpenStore(f.dir, delta)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	f.checkAll(t, restarted, "restarted store")

	// An empty delta has nothing to compact and must not record anything.
	if _, err := f.store.CompactAndRecord(context.Background(), f.dir, rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 {
		t.Errorf("an empty compaction recorded a watermark: %v", rec.calls)
	}
}

// Entries merged while a compaction is writing are not in the generation it
// writes. They must stay in the delta — above the new watermark — and survive
// a restart through the rebuild.
func TestEntriesMergedDuringCompactionSurvive(t *testing.T) {
	const partitions = 4
	f := newCompactFixture(t, partitions, 1000, 500)
	highWater := f.next - 1

	var during []index.Key
	afterFreeze = func() {
		b := f.builder(t, 300)
		for _, e := range b.entries {
			during = append(during, e.key)
		}
		// The way the batch path does it, under the guard. The freeze has
		// already released it, so this does not block.
		release := f.store.AssignGuard()
		defer release()
		if err := f.store.Delta().Merge(b); err != nil {
			t.Errorf("Merge during compaction: %v", err)
		}
		// Visible immediately, mid-compaction.
		for _, k := range during {
			if _, ok := f.store.Lookup(k); !ok {
				t.Errorf("key merged during compaction not visible before the swap")
				return
			}
		}
	}
	defer func() { afterFreeze = nil }()

	rec := &recorder{}
	w, err := f.store.CompactAndRecord(context.Background(), f.dir, rec)
	afterFreeze = nil
	if err != nil {
		t.Fatal(err)
	}
	if w != highWater {
		t.Fatalf("watermark = %d, want the freeze's high-water mark %d", w, highWater)
	}
	if n := f.store.Delta().Len(); n != len(during) {
		t.Fatalf("delta holds %d after compaction, want the %d merged during it", n, len(during))
	}
	f.checkAll(t, f.store, "live store")

	// They are in the delta and not in the new shards, which is why the delta
	// must keep them.
	for _, k := range during {
		f.store.genMu.RLock()
		_, inShard := f.store.shards[k.Partition(partitions)].Lookup(k)
		f.store.genMu.RUnlock()
		if inShard {
			t.Fatalf("key merged after the freeze was written into the shards")
		}
	}

	// A restart rebuilds exactly them from the system of record.
	delta := NewDelta(w)
	if err := delta.Rebuild(f.src, w); err != nil {
		t.Fatal(err)
	}
	if delta.Len() != len(during) {
		t.Fatalf("rebuild found %d rows above %d, want %d", delta.Len(), w, len(during))
	}
	restarted, err := OpenStore(f.dir, delta)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	f.checkAll(t, restarted, "restarted store")

	// And the next compaction folds them in.
	w2, err := f.store.CompactAndRecord(context.Background(), f.dir, rec)
	if err != nil {
		t.Fatal(err)
	}
	if w2 != f.next-1 || f.store.Delta().Len() != 0 {
		t.Fatalf("second compaction: watermark %d (want %d), delta %d (want 0)",
			w2, f.next-1, f.store.Delta().Len())
	}
	f.checkAll(t, f.store, "after the second compaction")
}

// A compaction that fails partway leaves the old generation serving, the delta
// as it was, and no new files behind; the next attempt succeeds.
func TestFailedCompactionLeavesOldGenerationServing(t *testing.T) {
	const partitions = 4
	f := newCompactFixture(t, partitions, 1000, 400)
	before := f.store.Delta().Len()

	// A directory where partition 2's .new file must go makes its write fail
	// after partitions 0 and 1 have been written.
	obstacle := ShardPath(f.dir, 2, partitions) + ".new"
	if err := os.Mkdir(obstacle, 0o700); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	if _, err := f.store.CompactAndRecord(context.Background(), f.dir, rec); err == nil {
		t.Fatal("compaction succeeded despite an unwritable partition")
	}
	if len(rec.calls) != 0 {
		t.Errorf("a failed compaction recorded a watermark: %v", rec.calls)
	}
	if got := f.store.Delta().Len(); got != before {
		t.Errorf("delta holds %d after a failed compaction, want %d", got, before)
	}
	if got := f.store.Delta().Watermark(); got != 100 {
		t.Errorf("delta watermark moved to %d on a failed compaction", got)
	}
	f.checkAll(t, f.store, "after the failed compaction")
	os.Remove(obstacle)
	if l := leftovers(t, f.dir); len(l) != 0 {
		t.Errorf("failed compaction left files behind: %v", l)
	}
	for p := 0; p < partitions; p++ {
		r, err := Open(ShardPath(f.dir, p, partitions))
		if err != nil {
			t.Fatal(err)
		}
		if r.Watermark() != 100 {
			t.Errorf("partition %d on disk has watermark %d; the old generation was replaced", p, r.Watermark())
		}
		r.Close()
	}

	if _, err := f.store.CompactAndRecord(context.Background(), f.dir, rec); err != nil {
		t.Fatalf("retry: %v", err)
	}
	f.checkAll(t, f.store, "after the retry")
}

// Concurrent assigners under the guard, lookups, and repeated in-place
// compactions: at the end every mapping resolves from the live store and from
// a restart at the last recorded watermark.
func TestCompactionUnderLoadLosesNothing(t *testing.T) {
	const partitions = 4
	f := newCompactFixture(t, partitions, 500, 100)

	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		stop = make(chan struct{})
	)
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				release := f.store.AssignGuard()
				mu.Lock()
				b := f.builder(t, 16)
				mu.Unlock()
				err := f.store.Delta().Merge(b)
				release()
				if err != nil {
					t.Errorf("Merge: %v", err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			var k index.Key
			rand.Read(k[:])
			f.store.Lookup(k)
		}
	}()

	rec := &recorder{}
	for i := 0; i < 5; i++ {
		if _, err := f.store.CompactAndRecord(context.Background(), f.dir, rec); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("compaction %d: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()

	f.checkAll(t, f.store, "live store")

	last := int64(100)
	if n := len(rec.calls); n > 0 {
		last = rec.calls[n-1]
	}
	delta := NewDelta(last)
	if err := delta.Rebuild(f.src, last); err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenStore(f.dir, delta)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	f.checkAll(t, restarted, "restarted store")
}
