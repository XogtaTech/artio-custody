package shard

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
)

// corpus builds n random mappings spread across partitions, bucketed and
// sorted the way the batch path produces them.
func corpus(t testing.TB, n, partitions int) [][]Entry {
	t.Helper()

	buckets := make([][]Entry, partitions)
	seen := make(map[index.Key]struct{}, n)
	for len(seen) < n {
		var k index.Key
		if _, err := rand.Read(k[:]); err != nil {
			t.Fatal(err)
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}

		tok, err := token.Generate()
		if err != nil {
			t.Fatal(err)
		}
		p := k.Partition(partitions)
		buckets[p] = append(buckets[p], Entry{Key: k, Token: tok})
	}
	for _, b := range buckets {
		sortEntries(b)
	}
	return buckets
}

func writeShard(t testing.TB, dir string, partition, partitions int, watermark int64, entries []Entry) string {
	t.Helper()

	path := ShardPath(dir, partition, partitions)
	w, err := Create(path, CreateOptions{
		Partition: partition, Partitions: partitions, Watermark: watermark,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := w.Append(e.Key, e.Token); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return path
}

// The corpus is deliberately larger than SparseStride so the two-level search
// is actually exercised; a shard under 1024 records never consults the sparse
// index at all.
const testCorpus = 5000

func TestWriteReadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	buckets := corpus(t, testCorpus, 1)
	entries := buckets[0]

	path := writeShard(t, dir, 0, 1, 42, entries)

	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if r.Len() != len(entries) {
		t.Fatalf("Len = %d, want %d", r.Len(), len(entries))
	}
	if r.Watermark() != 42 {
		t.Errorf("Watermark = %d, want 42", r.Watermark())
	}
	if p, n := r.Partition(); p != 0 || n != 1 {
		t.Errorf("Partition = (%d, %d), want (0, 1)", p, n)
	}

	for i, want := range entries {
		k, tok := r.At(i)
		if k != want.Key || tok != want.Token {
			t.Fatalf("At(%d) = (%v, %v), want (%v, %v)", i, k, tok, want.Key, want.Token)
		}
	}
	if err := r.Verify(); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

// Every key must be findable, and nothing else may be. The second half matters
// more: a false hit returns another card's token, and a false miss mints a
// duplicate.
func TestLookupExhaustive(t *testing.T) {
	dir := t.TempDir()
	entries := corpus(t, testCorpus, 1)[0]
	r, err := Open(writeShard(t, dir, 0, 1, 1, entries))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	for _, e := range entries {
		got, ok := r.Lookup(e.Key)
		if !ok {
			t.Fatalf("key %v not found", e.Key)
		}
		if got != e.Token {
			t.Fatalf("key %v = %v, want %v", e.Key, got, e.Token)
		}
	}

	present := make(map[index.Key]struct{}, len(entries))
	for _, e := range entries {
		present[e.Key] = struct{}{}
	}
	for i := 0; i < 20000; i++ {
		var k index.Key
		rand.Read(k[:])
		if _, real := present[k]; real {
			continue
		}
		if tok, ok := r.Lookup(k); ok {
			t.Fatalf("absent key %v resolved to %v", k, tok)
		}
	}
}

// Keys at and around a stride boundary are where a two-level search goes wrong.
func TestLookupAtStrideBoundaries(t *testing.T) {
	dir := t.TempDir()
	entries := corpus(t, testCorpus, 1)[0]
	r, err := Open(writeShard(t, dir, 0, 1, 1, entries))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	for i := 0; i < len(entries); i++ {
		atBoundary := i%SparseStride == 0 || i%SparseStride == SparseStride-1
		if !atBoundary && i != len(entries)-1 {
			continue
		}
		got, ok := r.Lookup(entries[i].Key)
		if !ok || got != entries[i].Token {
			t.Fatalf("record %d at a stride boundary did not resolve", i)
		}
	}
}

func TestLookupOnEmptyShard(t *testing.T) {
	dir := t.TempDir()
	r, err := Open(writeShard(t, dir, 0, 1, 0, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if r.Len() != 0 {
		t.Fatalf("Len = %d, want 0", r.Len())
	}
	var k index.Key
	if _, ok := r.Lookup(k); ok {
		t.Error("empty shard returned a hit")
	}
}

// The dominant path from section 5.
func TestMergeScanMatchesLookup(t *testing.T) {
	dir := t.TempDir()
	entries := corpus(t, testCorpus, 1)[0]
	r, err := Open(writeShard(t, dir, 0, 1, 1, entries))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// A batch mixing known keys with new ones, sorted as the batch path does.
	var batch []index.Key
	want := make(map[index.Key]token.Token)
	for i, e := range entries {
		if i%3 == 0 {
			batch = append(batch, e.Key)
			want[e.Key] = e.Token
		}
	}
	for i := 0; i < 2000; i++ {
		var k index.Key
		rand.Read(k[:])
		batch = append(batch, k)
	}
	slices.SortFunc(batch, func(a, b index.Key) int { return a.Compare(b) })

	got := make(map[index.Key]token.Token)
	if err := r.MergeScan(batch, func(i int, tok token.Token) {
		got[batch[i]] = tok
	}); err != nil {
		t.Fatal(err)
	}

	if len(got) != len(want) {
		t.Fatalf("MergeScan found %d, want %d", len(got), len(want))
	}
	for k, w := range want {
		if got[k] != w {
			t.Fatalf("key %v = %v, want %v", k, got[k], w)
		}
	}
}

// Sparse and dense batches take different paths through the galloping search.
func TestMergeScanBatchDensities(t *testing.T) {
	dir := t.TempDir()
	entries := corpus(t, testCorpus, 1)[0]
	r, err := Open(writeShard(t, dir, 0, 1, 1, entries))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	for _, stride := range []int{1, 2, 17, 500, 4999} {
		t.Run(fmt.Sprintf("every-%d", stride), func(t *testing.T) {
			var batch []index.Key
			for i := 0; i < len(entries); i += stride {
				batch = append(batch, entries[i].Key)
			}
			n := 0
			if err := r.MergeScan(batch, func(i int, tok token.Token) { n++ }); err != nil {
				t.Fatal(err)
			}
			if n != len(batch) {
				t.Errorf("resolved %d of %d", n, len(batch))
			}
		})
	}
}

func TestMergeScanRejectsUnsortedBatch(t *testing.T) {
	dir := t.TempDir()
	entries := corpus(t, 100, 1)[0]
	r, err := Open(writeShard(t, dir, 0, 1, 1, entries))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	batch := []index.Key{entries[5].Key, entries[1].Key}
	if err := r.MergeScan(batch, func(int, token.Token) {}); !errors.Is(err, ErrUnsorted) {
		t.Errorf("MergeScan = %v, want ErrUnsorted", err)
	}
}

func TestWriterRejectsBadInput(t *testing.T) {
	dir := t.TempDir()

	t.Run("descending keys", func(t *testing.T) {
		w, err := Create(filepath.Join(dir, "a.dat"), CreateOptions{Partitions: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer w.Abort()
		tok, _ := token.Generate()
		if err := w.Append(index.Key{5}, tok); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(index.Key{1}, tok); !errors.Is(err, ErrUnsorted) {
			t.Errorf("Append descending = %v, want ErrUnsorted", err)
		}
	})

	// A repeated pan_hmac means one PAN with two tokens — the invariant the
	// platform exists to hold.
	t.Run("duplicate key", func(t *testing.T) {
		w, err := Create(filepath.Join(dir, "b.dat"), CreateOptions{Partitions: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer w.Abort()
		tok, _ := token.Generate()
		if err := w.Append(index.Key{5}, tok); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(index.Key{5}, tok); err == nil {
			t.Error("Append accepted a duplicate key")
		}
	})

	t.Run("zero token", func(t *testing.T) {
		w, err := Create(filepath.Join(dir, "c.dat"), CreateOptions{Partitions: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer w.Abort()
		if err := w.Append(index.Key{1}, token.Zero); err == nil {
			t.Error("Append accepted the reserved zero token")
		}
	})

	// A key written to the wrong shard is invisible to every lookup, because
	// routing sends it somewhere else.
	t.Run("key outside the partition", func(t *testing.T) {
		w, err := Create(filepath.Join(dir, "d.dat"), CreateOptions{Partition: 0, Partitions: 2})
		if err != nil {
			t.Fatal(err)
		}
		defer w.Abort()
		tok, _ := token.Generate()
		high := index.Key{0xff, 0xff, 0xff, 0xff}
		if err := w.Append(high, tok); !errors.Is(err, ErrOutOfRange) {
			t.Errorf("Append = %v, want ErrOutOfRange", err)
		}
	})
}

// A shard only becomes visible on rename, so an interrupted build leaves
// nothing for a reader to pick up.
func TestAbortLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	path := ShardPath(dir, 0, 1)

	w, err := Create(path, CreateOptions{Partitions: 1})
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := token.Generate()
	if err := w.Append(index.Key{1}, tok); err != nil {
		t.Fatal(err)
	}
	if err := w.Abort(); err != nil {
		t.Fatal(err)
	}

	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("directory holds %d files after Abort, want 0", len(entries))
	}
}

// A truncated shard answers "not found" for everything past the truncation,
// which mints duplicates rather than raising an error. Open must reject it.
func TestOpenRejectsCorruptFiles(t *testing.T) {
	dir := t.TempDir()
	entries := corpus(t, 2000, 1)[0]
	good := writeShard(t, dir, 0, 1, 1, entries)
	raw, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		make func([]byte) []byte
		want error
	}{
		{"truncated body", func(b []byte) []byte { return b[:len(b)/2] }, ErrCorrupt},
		{"header only", func(b []byte) []byte { return b[:HeaderLen] }, ErrCorrupt},
		{"bad magic", func(b []byte) []byte {
			c := slices.Clone(b)
			c[0] ^= 0xff
			return c
		}, ErrBadMagic},
		{"future version", func(b []byte) []byte {
			c := slices.Clone(b)
			c[8] = 99
			return c
		}, ErrBadVersion},
		// 2^59 records at stride 1 is 32 * 2^59 = 2^64 bytes: the data and
		// sparse lengths used to wrap to zero, pass the size check, and panic
		// slicing a data region that ends far past the file.
		{"record count wraps the size", func(b []byte) []byte {
			c := slices.Clone(b)
			const count = uint64(1) << 59
			binary.LittleEndian.PutUint64(c[28:36], count)
			binary.LittleEndian.PutUint32(c[52:56], 1)
			binary.LittleEndian.PutUint64(c[44:52], HeaderLen+count*RecordLen)
			return c
		}, ErrCorrupt},
		{"record count all ones", func(b []byte) []byte {
			c := slices.Clone(b)
			binary.LittleEndian.PutUint64(c[28:36], ^uint64(0))
			return c
		}, ErrCorrupt},
		{"one record more than fits", func(b []byte) []byte {
			c := slices.Clone(b)
			count := (uint64(len(c))-HeaderLen)/RecordLen + 1
			binary.LittleEndian.PutUint64(c[28:36], count)
			binary.LittleEndian.PutUint64(c[44:52], HeaderLen+count*RecordLen)
			return c
		}, ErrCorrupt},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, "corrupt-"+tc.name+".dat")
			if err := os.WriteFile(p, tc.make(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("Open panicked on a %s file: %v", tc.name, p)
				}
			}()
			r, err := Open(p)
			if err == nil {
				r.Close()
				t.Fatalf("Open accepted a %s file", tc.name)
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("Open = %v, want %v", err, tc.want)
			}
		})
	}
}

// A shard built under a different pan_hmac truncation would parse, look sorted,
// and simply never match anything.
func TestOpenRejectsWrongKeyWidth(t *testing.T) {
	dir := t.TempDir()
	good := writeShard(t, dir, 0, 1, 1, corpus(t, 10, 1)[0])
	raw, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	raw[20] = 8 // KeyLen

	p := filepath.Join(dir, "wrongwidth.dat")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := Open(p); err == nil {
		r.Close()
		t.Error("Open accepted a shard with 8-byte keys")
	}
}

// ---------------------------------------------------------------- delta ----

func TestDeltaBasics(t *testing.T) {
	d := NewDelta(100)
	if d.Watermark() != 100 {
		t.Errorf("Watermark = %d, want 100", d.Watermark())
	}

	b := NewBuilder(4)
	k1, k2 := index.Key{1}, index.Key{2}
	t1, _ := token.Generate()
	t2, _ := token.Generate()
	b.Add(101, k1, t1)
	b.Add(102, k2, t2)

	if err := d.Merge(b); err != nil {
		t.Fatal(err)
	}
	if d.Len() != 2 {
		t.Errorf("Len = %d, want 2", d.Len())
	}
	if d.Highest() != 102 {
		t.Errorf("Highest = %d, want 102", d.Highest())
	}
	if got, ok := d.Get(k1); !ok || got != t1 {
		t.Errorf("Get(k1) = (%v, %v), want (%v, true)", got, ok, t1)
	}
	if _, ok := d.Get(index.Key{9}); ok {
		t.Error("Get returned a hit for an absent key")
	}
}

// An entry at or below the watermark should already be in a shard. Accepting it
// silently would mask a watermark that has run ahead of the shards.
func TestDeltaRejectsEntryBelowWatermark(t *testing.T) {
	d := NewDelta(100)
	b := NewBuilder(1)
	tok, _ := token.Generate()
	b.Add(100, index.Key{1}, tok)

	if err := d.Merge(b); err == nil {
		t.Error("Merge accepted an entry at the watermark")
	}
}

// One pan_hmac with two different tokens means the intra-batch dedupe failed or
// two workers assigned the same new PAN without going through ON CONFLICT.
func TestDeltaRejectsConflictingTokens(t *testing.T) {
	d := NewDelta(0)
	k := index.Key{1}
	t1, _ := token.Generate()
	t2, _ := token.Generate()

	b1 := NewBuilder(1)
	b1.Add(1, k, t1)
	if err := d.Merge(b1); err != nil {
		t.Fatal(err)
	}

	b2 := NewBuilder(1)
	b2.Add(2, k, t2)
	if err := d.Merge(b2); err == nil {
		t.Error("Merge accepted a second token for the same key")
	}
}

// mapSource is a RowSource over an in-memory table, standing in for the
// Postgres query the service module supplies.
type mapSource struct {
	rows []struct {
		id  int64
		key index.Key
		tok token.Token
	}
	err error
}

func (m *mapSource) RowsAfter(after int64, fn func(int64, index.Key, token.Token) error) error {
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

func (m *mapSource) add(id int64, k index.Key, t token.Token) {
	m.rows = append(m.rows, struct {
		id  int64
		key index.Key
		tok token.Token
	}{id, k, t})
}

// The test section 8 asks for by name.
//
// "The delta must be exactly reconstructible on restart via SELECT ... WHERE
// token_id > W. If the watermark is wrong or the delta is lost with no rebuild,
// the system silently re-tokenizes known PANs. Write a test for this."
func TestDeltaSurvivesUncleanRestart(t *testing.T) {
	const watermark = 1000

	// Postgres holds everything. The shards hold up to the watermark; the
	// delta holds the rest and lives only in memory.
	src := &mapSource{}
	inShards := make(map[index.Key]token.Token)
	afterWatermark := make(map[index.Key]token.Token)

	for i := int64(1); i <= 1500; i++ {
		var k index.Key
		rand.Read(k[:])
		tok, _ := token.Generate()
		src.add(i, k, tok)
		if i <= watermark {
			inShards[k] = tok
		} else {
			afterWatermark[k] = tok
		}
	}

	// Before the crash.
	live := NewDelta(watermark)
	b := NewBuilder(len(afterWatermark))
	for _, r := range src.rows {
		if r.id > watermark {
			b.Add(r.id, r.key, r.tok)
		}
	}
	if err := live.Merge(b); err != nil {
		t.Fatal(err)
	}

	// The crash. The delta was memory; it is gone. Postgres is not.
	restarted := NewDelta(watermark)
	if restarted.Len() != 0 {
		t.Fatal("a fresh delta is not empty")
	}
	if err := restarted.Rebuild(src, watermark); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}

	if restarted.Len() != live.Len() {
		t.Fatalf("rebuilt delta holds %d, want %d", restarted.Len(), live.Len())
	}
	if restarted.Highest() != live.Highest() {
		t.Errorf("rebuilt Highest = %d, want %d", restarted.Highest(), live.Highest())
	}

	// Every mapping assigned after the watermark must be found. Each one
	// missing is a card that gets a second token on its next appearance.
	for k, want := range afterWatermark {
		got, ok := restarted.Get(k)
		if !ok {
			t.Fatalf("key %v lost across restart", k)
		}
		if got != want {
			t.Fatalf("key %v = %v after restart, want %v", k, got, want)
		}
	}

	// And nothing below the watermark belongs in the delta — those live in the
	// shards, and duplicating them would hide a compaction that never ran.
	for k := range inShards {
		if _, ok := restarted.Get(k); ok {
			t.Fatalf("key %v is below the watermark but present in the delta", k)
		}
	}
}

// A failed rebuild must leave the previous delta intact. A partially rebuilt
// delta is worse than a stale one: it looks complete and is not.
func TestRebuildFailureLeavesDeltaIntact(t *testing.T) {
	d := NewDelta(0)
	k := index.Key{1}
	tok, _ := token.Generate()
	b := NewBuilder(1)
	b.Add(1, k, tok)
	if err := d.Merge(b); err != nil {
		t.Fatal(err)
	}

	if err := d.Rebuild(&mapSource{err: errors.New("connection reset")}, 0); err == nil {
		t.Fatal("Rebuild succeeded despite a source error")
	}
	if d.Len() != 1 {
		t.Errorf("delta holds %d after a failed rebuild, want 1", d.Len())
	}
	if got, ok := d.Get(k); !ok || got != tok {
		t.Error("delta lost its contents after a failed rebuild")
	}
}

// ---------------------------------------------------------------- store ----

// Completeness: shards ∪ delta. This is the property a duplicate token comes
// from violating.
func TestStoreIsTheUnionOfShardsAndDelta(t *testing.T) {
	const partitions = 8
	dir := t.TempDir()

	buckets := corpus(t, 4000, partitions)
	var readers []*Reader
	inShards := make(map[index.Key]token.Token)
	for p := 0; p < partitions; p++ {
		path := writeShard(t, dir, p, partitions, 500, buckets[p])
		r, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, r)
		for _, e := range buckets[p] {
			inShards[e.Key] = e.Token
		}
	}

	delta := NewDelta(500)
	inDelta := make(map[index.Key]token.Token)
	b := NewBuilder(1000)
	for i := int64(0); i < 1000; i++ {
		var k index.Key
		rand.Read(k[:])
		tok, _ := token.Generate()
		b.Add(501+i, k, tok)
		inDelta[k] = tok
	}
	if err := delta.Merge(b); err != nil {
		t.Fatal(err)
	}

	s, err := NewStore(readers, delta)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if missing := s.MissingPartitions(); len(missing) != 0 {
		t.Errorf("MissingPartitions = %v, want none", missing)
	}

	for k, want := range inShards {
		got, ok := s.Lookup(k)
		if !ok || got != want {
			t.Fatalf("shard key %v = (%v, %v), want (%v, true)", k, got, ok, want)
		}
	}
	for k, want := range inDelta {
		got, ok := s.Lookup(k)
		if !ok || got != want {
			t.Fatalf("delta key %v = (%v, %v), want (%v, true)", k, got, ok, want)
		}
	}
	for i := 0; i < 5000; i++ {
		var k index.Key
		rand.Read(k[:])
		if _, known := inShards[k]; known {
			continue
		}
		if _, known := inDelta[k]; known {
			continue
		}
		if tok, ok := s.Lookup(k); ok {
			t.Fatalf("unknown key %v resolved to %v", k, tok)
		}
	}
}

// MergeScanPartition must consult the delta too, or every PAN assigned since
// the last compaction looks new on the next batch.
func TestMergeScanPartitionIncludesDelta(t *testing.T) {
	const partitions = 4
	dir := t.TempDir()

	buckets := corpus(t, 2000, partitions)
	var readers []*Reader
	for p := 0; p < partitions; p++ {
		r, err := Open(writeShard(t, dir, p, partitions, 100, buckets[p]))
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, r)
	}

	// A key that exists only in the delta, in partition 0.
	delta := NewDelta(100)
	var fresh index.Key
	for {
		rand.Read(fresh[:])
		if fresh.Partition(partitions) == 0 {
			break
		}
	}
	freshTok, _ := token.Generate()
	b := NewBuilder(1)
	b.Add(101, fresh, freshTok)
	if err := delta.Merge(b); err != nil {
		t.Fatal(err)
	}

	s, err := NewStore(readers, delta)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	batch := []index.Key{buckets[0][0].Key, fresh}
	slices.SortFunc(batch, func(a, b index.Key) int { return a.Compare(b) })

	got := make(map[index.Key]token.Token)
	if err := s.MergeScanPartition(0, batch, func(i int, tok token.Token) {
		got[batch[i]] = tok
	}); err != nil {
		t.Fatal(err)
	}

	if got[fresh] != freshTok {
		t.Errorf("delta-only key resolved to %v, want %v", got[fresh], freshTok)
	}
	if got[buckets[0][0].Key] != buckets[0][0].Token {
		t.Error("shard key did not resolve through MergeScanPartition")
	}
}

func TestNewStoreRejectsOverlappingShards(t *testing.T) {
	dir := t.TempDir()
	buckets := corpus(t, 200, 2)

	a, err := Open(writeShard(t, dir, 0, 2, 1, buckets[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	// A second file covering the same partition.
	dup := filepath.Join(dir, "dup.dat")
	w, err := Create(dup, CreateOptions{Partition: 0, Partitions: 2, Watermark: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range buckets[0] {
		if err := w.Append(e.Key, e.Token); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	bdup, err := Open(dup)
	if err != nil {
		t.Fatal(err)
	}
	defer bdup.Close()

	if _, err := NewStore([]*Reader{a, bdup}, NewDelta(0)); !errors.Is(err, ErrPartitioned) {
		t.Errorf("NewStore = %v, want ErrPartitioned", err)
	}
}

// Compaction folds the delta into a new generation. Nothing may be lost.
func TestCompactPreservesEverything(t *testing.T) {
	const partitions = 4
	dir := t.TempDir()

	buckets := corpus(t, 3000, partitions)
	var readers []*Reader
	all := make(map[index.Key]token.Token)
	for p := 0; p < partitions; p++ {
		r, err := Open(writeShard(t, dir, p, partitions, 200, buckets[p]))
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, r)
		for _, e := range buckets[p] {
			all[e.Key] = e.Token
		}
	}

	delta := NewDelta(200)
	b := NewBuilder(800)
	for i := int64(0); i < 800; i++ {
		var k index.Key
		rand.Read(k[:])
		tok, _ := token.Generate()
		b.Add(201+i, k, tok)
		all[k] = tok
	}
	if err := delta.Merge(b); err != nil {
		t.Fatal(err)
	}

	s, err := NewStore(readers, delta)
	if err != nil {
		t.Fatal(err)
	}

	newDir := t.TempDir()
	newWatermark, err := s.Compact(newDir)
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if newWatermark != 1000 {
		t.Errorf("new watermark = %d, want 1000", newWatermark)
	}
	s.Close()

	// Compact renames the new generation into place itself; nothing is left
	// under a .new name.
	for p := 0; p < partitions; p++ {
		if _, err := os.Stat(ShardPath(newDir, p, partitions) + ".new"); !os.IsNotExist(err) {
			t.Errorf("partition %d: .new file left behind (%v)", p, err)
		}
	}

	compacted, err := OpenStore(newDir, NewDelta(newWatermark))
	if err != nil {
		t.Fatal(err)
	}
	defer compacted.Close()

	total := 0
	for p := 0; p < partitions; p++ {
		r := compacted.shards[p]
		if err := r.Verify(); err != nil {
			t.Fatalf("partition %d: %v", p, err)
		}
		if r.Watermark() != newWatermark {
			t.Errorf("partition %d watermark = %d, want %d", p, r.Watermark(), newWatermark)
		}
		total += r.Len()
	}
	if total != len(all) {
		t.Fatalf("compacted shards hold %d mappings, want %d", total, len(all))
	}

	// With an empty delta, every mapping must now come from the shards alone.
	for k, want := range all {
		got, ok := compacted.Lookup(k)
		if !ok || got != want {
			t.Fatalf("key %v = (%v, %v) after compaction, want (%v, true)", k, got, ok, want)
		}
	}
}

// One reader per hash range, plus the API path sharing readers across requests.
// Run with -race.
func TestConcurrentLookup(t *testing.T) {
	const partitions = 4
	dir := t.TempDir()

	buckets := corpus(t, 4000, partitions)
	var readers []*Reader
	for p := 0; p < partitions; p++ {
		r, err := Open(writeShard(t, dir, p, partitions, 1, buckets[p]))
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, r)
	}
	s, err := NewStore(readers, NewDelta(1))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for p := 0; p < partitions; p++ {
				for _, e := range buckets[p] {
					got, ok := s.Lookup(e.Key)
					if !ok || got != e.Token {
						t.Errorf("worker %d: key %v did not resolve", w, e.Key)
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
}

// Concurrent readers alongside a merging writer — the shape of the batch path,
// where lookups continue while a previous batch's assignments are folded in.
func TestConcurrentLookupDuringMerge(t *testing.T) {
	d := NewDelta(0)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := int64(1); i <= 500; i++ {
			b := NewBuilder(1)
			var k index.Key
			k[0] = byte(i)
			k[1] = byte(i >> 8)
			tok, _ := token.Generate()
			b.Add(i, k, tok)
			if err := d.Merge(b); err != nil {
				t.Errorf("Merge: %v", err)
				return
			}
		}
	}()

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				var k index.Key
				k[0] = byte(i % 256)
				d.Get(k)
				d.Len()
				d.Highest()
			}
		}()
	}
	wg.Wait()
}

func BenchmarkLookup(b *testing.B) {
	dir := b.TempDir()
	entries := corpus(b, 200000, 1)[0]
	r, err := Open(writeShard(b, dir, 0, 1, 1, entries))
	if err != nil {
		b.Fatal(err)
	}
	defer r.Close()

	keys := make([]index.Key, 1000)
	for i := range keys {
		keys[i] = entries[i*97%len(entries)].Key
	}

	b.ReportAllocs()
	b.ResetTimer()
	i := 0
	for b.Loop() {
		if _, ok := r.Lookup(keys[i%len(keys)]); !ok {
			b.Fatal("miss")
		}
		i++
	}
}

func BenchmarkMergeScan(b *testing.B) {
	dir := b.TempDir()
	entries := corpus(b, 200000, 1)[0]
	r, err := Open(writeShard(b, dir, 0, 1, 1, entries))
	if err != nil {
		b.Fatal(err)
	}
	defer r.Close()

	// One batch key per 20 shard records, roughly the 10M-against-500M ratio.
	batch := make([]index.Key, 0, len(entries)/20)
	for i := 0; i < len(entries); i += 20 {
		batch = append(batch, entries[i].Key)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		n := 0
		if err := r.MergeScan(batch, func(int, token.Token) { n++ }); err != nil {
			b.Fatal(err)
		}
		if n != len(batch) {
			b.Fatalf("resolved %d of %d", n, len(batch))
		}
	}
	b.ReportMetric(float64(len(batch)), "keys/op")
}
