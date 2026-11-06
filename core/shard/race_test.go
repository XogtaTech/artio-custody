package shard

import (
	"crypto/rand"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xogtatech/snook-custody/core/index"
	"github.com/xogtatech/snook-custody/core/token"
)

// Interleavings, not states. The tests elsewhere in this package check that
// each operation is correct in isolation; these check that they are still
// correct when they overlap, which is the only way the batch path ever actually
// runs them.
//
// All of these are meant to be run under -race. A pass without it says almost
// nothing.

// Compaction snapshots the delta while assignment is still merging into it.
// Section 8 makes the delta a correctness dependency rather than a cache, so a
// snapshot that tears — missing an entry that was mid-merge — produces a shard
// generation that silently lacks mappings, and every one of those cards gets a
// second token on its next appearance.
func TestCompactionRacesAssignment(t *testing.T) {
	const partitions = 4
	dir := t.TempDir()

	var readers []*Reader
	for p := 0; p < partitions; p++ {
		w, err := Create(ShardPath(dir, p, partitions),
			CreateOptions{Partition: p, Partitions: partitions})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		r, err := Open(ShardPath(dir, p, partitions))
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, r)
	}
	delta := NewDelta(0)
	store, err := NewStore(readers, delta)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Everything assigned, so the compacted generation can be checked against
	// a complete record afterwards.
	var (
		mu       sync.Mutex
		assigned = map[index.Key]token.Token{}
		nextID   atomic.Int64
	)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Assigners, merging into the delta continuously.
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
				// The batch path holds the assignment guard from token_id
				// allocation to merge; without it a compaction could freeze
				// between the two and record a watermark above an unmerged id.
				release := store.AssignGuard()
				b := NewBuilder(16)
				local := map[index.Key]token.Token{}
				for i := 0; i < 16; i++ {
					var k index.Key
					rand.Read(k[:])
					tok, err := token.Generate()
					if err != nil {
						release()
						t.Error(err)
						return
					}
					b.Add(nextID.Add(1), k, tok)
					local[k] = tok
				}
				err := delta.Merge(b)
				release()
				if err != nil {
					t.Errorf("Merge: %v", err)
					return
				}
				// Record only after the merge returns, which is the point at
				// which the batch path would consider the mapping published.
				mu.Lock()
				for k, v := range local {
					assigned[k] = v
				}
				mu.Unlock()
			}
		}()
	}

	// Readers, so lookups overlap the merges and the snapshot.
	for r := 0; r < 4; r++ {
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
				store.Lookup(k)
				delta.Len()
				delta.Highest()
			}
		}()
	}

	// Compactions, overlapping both.
	compactDirs := make([]string, 0, 5)
	for c := 0; c < 5; c++ {
		time.Sleep(20 * time.Millisecond)
		out := t.TempDir()
		if _, err := store.Compact(out); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("Compact under load: %v", err)
		}
		compactDirs = append(compactDirs, out)
	}

	close(stop)
	wg.Wait()

	// A snapshot taken mid-merge must still be internally consistent: every
	// mapping it contains must be one that was genuinely assigned, and the
	// shard files must be well formed.
	for _, out := range compactDirs {
		s, err := OpenStore(out, NewDelta(0))
		if err != nil {
			t.Fatalf("compacted generation is unreadable: %v", err)
		}
		for p := 0; p < partitions; p++ {
			r := s.shards[p]
			if r == nil {
				continue
			}
			if err := r.Verify(); err != nil {
				s.Close()
				t.Fatalf("compacted shard %d is malformed: %v", p, err)
			}
			for i := 0; i < r.Len(); i++ {
				k, tok := r.At(i)
				mu.Lock()
				want, ok := assigned[k]
				mu.Unlock()
				if !ok {
					s.Close()
					t.Fatalf("compacted shard holds key %v that was never assigned", k)
				}
				if want != tok {
					s.Close()
					t.Fatalf("key %v compacted as %v, was assigned %v", k, tok, want)
				}
			}
		}
		s.Close()
	}
}

// Rebuild replaces the delta's map wholesale while lookups are in flight. On an
// unclean restart this is exactly what happens: the service comes up, readers
// start, and the replay lands underneath them.
func TestDeltaRebuildRacesLookups(t *testing.T) {
	d := NewDelta(0)

	src := &racingSource{}
	for i := int64(1); i <= 2000; i++ {
		var k index.Key
		rand.Read(k[:])
		tok, err := token.Generate()
		if err != nil {
			t.Fatal(err)
		}
		src.add(i, k, tok)
	}
	if err := d.Rebuild(src, 0); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, e := range src.rows {
					// Every key in the source must resolve at every instant.
					// A rebuild that published a partial map would show up
					// here as a miss.
					if _, ok := d.Get(e.key); !ok {
						t.Errorf("key %v vanished during a rebuild", e.key)
						return
					}
					break
				}
				d.Len()
				d.Watermark()
			}
		}()
	}

	for i := 0; i < 20; i++ {
		if err := d.Rebuild(src, 0); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("Rebuild under load: %v", err)
		}
	}
	close(stop)
	wg.Wait()
}

// A failed rebuild must not disturb readers either — the existing delta stays
// live, so a lookup during a failed replay must never miss.
func TestFailedRebuildDoesNotDisturbReaders(t *testing.T) {
	d := NewDelta(0)
	good := &racingSource{}
	var keys []index.Key
	for i := int64(1); i <= 500; i++ {
		var k index.Key
		rand.Read(k[:])
		tok, _ := token.Generate()
		good.add(i, k, tok)
		keys = append(keys, k)
	}
	if err := d.Rebuild(good, 0); err != nil {
		t.Fatal(err)
	}

	bad := &racingSource{err: errAlways}
	var wg sync.WaitGroup
	stop := make(chan struct{})

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, k := range keys {
					if _, ok := d.Get(k); !ok {
						t.Errorf("key %v lost during a failed rebuild", k)
						return
					}
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		if err := d.Rebuild(bad, 0); err == nil {
			close(stop)
			wg.Wait()
			t.Fatal("a failing source produced a successful rebuild")
		}
	}
	close(stop)
	wg.Wait()
}

var errAlways = fmt.Errorf("racing source: deliberate failure")

type racingSource struct {
	rows []struct {
		id  int64
		key index.Key
		tok token.Token
	}
	err error
}

func (m *racingSource) add(id int64, k index.Key, t token.Token) {
	m.rows = append(m.rows, struct {
		id  int64
		key index.Key
		tok token.Token
	}{id, k, t})
}

func (m *racingSource) RowsAfter(after int64, fn func(int64, index.Key, token.Token) error) error {
	if m.err != nil {
		return m.err
	}
	for _, r := range m.rows {
		if r.id <= after {
			continue
		}
		if err := fn(r.id, r.key, r.tok); err != nil {
			return err
		}
	}
	return nil
}

// Two builders merging the same key concurrently must not produce two tokens
// for it. The batch path deduplicates before assignment, so this should be
// unreachable — which is exactly why it is worth asserting: a future change
// that removes the dedupe should fail here rather than in production.
func TestConcurrentMergeOfTheSameKey(t *testing.T) {
	d := NewDelta(0)
	var k index.Key
	rand.Read(k[:])
	tok, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var conflicts atomic.Int64
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			b := NewBuilder(1)
			b.Add(int64(w+1), k, tok)
			if err := d.Merge(b); err != nil {
				conflicts.Add(1)
			}
		}(w)
	}
	wg.Wait()

	// Same token from every worker, so no merge should have been rejected.
	if conflicts.Load() != 0 {
		t.Errorf("%d merges rejected for an identical mapping", conflicts.Load())
	}
	got, ok := d.Get(k)
	if !ok || got != tok {
		t.Errorf("key resolved to (%v, %v), want (%v, true)", got, ok, tok)
	}
	if d.Len() != 1 {
		t.Errorf("delta holds %d entries for one key", d.Len())
	}
}
