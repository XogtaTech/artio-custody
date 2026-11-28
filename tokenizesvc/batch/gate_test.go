package batch_test

// Tests of where the replication gate and the vault write sit in the batch,
// runnable without a database.
//
// The store here is a real pgstore.Store over a pool whose server does not
// exist. pgxpool connects lazily, so the store is constructible, and any call
// that reaches Postgres — the replication gate included — fails with a
// connection error. That turns "did this batch touch Postgres" into "did it
// fail", without faking the store.

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/obs/metrics"
	"github.com/xogtatech/artio-custody/core/shard"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/batch"
	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
)

// unreachableStore is a store whose every query fails.
func unreachableStore(t *testing.T) *pgstore.Store {
	t.Helper()
	pool, err := pgxpool.New(context.Background(),
		"host=/nonexistent-artio-custody-test port=1 user=nobody dbname=none connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store, err := pgstore.New(pool, pgstore.Config{Partitions: testPartitions})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// countingVault records every Store call and keeps the entries it was handed,
// so a test can check both how often the vault was called and that the PAN
// copies were zeroed afterwards.
type countingVault struct {
	mu      sync.Mutex
	calls   int
	entries [][]batch.VaultEntry
}

func (v *countingVault) Store(_ context.Context, entries []batch.VaultEntry) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	v.entries = append(v.entries, entries)
	return nil
}

// knownShards returns a shard store with empty shard files and a delta that
// already maps every PAN in known to a token.
func knownShards(t *testing.T, hasher *hasherClient, known [][]byte) (*shard.Store, map[index.Key]token.Token) {
	t.Helper()
	dir := t.TempDir()
	var readers []*shard.Reader
	for p := 0; p < testPartitions; p++ {
		path := shard.ShardPath(dir, p, testPartitions)
		w, err := shard.Create(path, shard.CreateOptions{Partition: p, Partitions: testPartitions})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		r, err := shard.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, r)
	}
	delta := shard.NewDelta(0)
	s, err := shard.NewStore(readers, delta)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	keys := make([]index.Key, len(known))
	if err := hasher.SumBatch(keys, known); err != nil {
		t.Fatal(err)
	}
	want := make(map[index.Key]token.Token, len(keys))
	toks := make([]token.Token, len(keys))
	if err := token.GenerateBatch(toks); err != nil {
		t.Fatal(err)
	}
	b := shard.NewBuilder(len(keys))
	for i, k := range keys {
		b.Add(int64(i+1), k, toks[i])
		want[k] = toks[i]
	}
	if err := delta.Merge(b); err != nil {
		t.Fatal(err)
	}
	return s, want
}

func newTokenizer(t *testing.T, store *pgstore.Store, hasher *hasherClient, shards *shard.Store, vault batch.VaultWriter) *batch.Tokenizer {
	t.Helper()
	tok, err := batch.New(batch.Config{
		Partitions: testPartitions,
		Workers:    4,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics:    metrics.NewRegistry(),
	}, hasher, store, shards, vault)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// A batch whose every PAN is already known assigns nothing, so it must not pay
// for — or depend on — the replication gate. The store here has the gate
// enabled and no reachable database: any Postgres call fails the batch.
func TestPureResolveBatchDoesNotTouchPostgres(t *testing.T) {
	store := unreachableStore(t)
	if !store.ReplicationGateEnabled() {
		t.Fatal("test store has the gate disabled; the test would assert nothing")
	}
	hasher := newHasherClient(t)
	pans := testPANs(200)
	shards, want := knownShards(t, hasher, pans)
	vault := &countingVault{}
	tok := newTokenizer(t, store, hasher, shards, vault)

	// Repeated, with duplicates, as the API path would send them.
	batchPANs := append(append([][]byte{}, pans...), pans[:50]...)
	res, err := tok.Tokenize(context.Background(), 1, batchPANs)
	if err != nil {
		t.Fatalf("pure-resolve batch failed — it reached Postgres: %v", err)
	}
	keys := make([]index.Key, len(batchPANs))
	if err := hasher.SumBatch(keys, batchPANs); err != nil {
		t.Fatal(err)
	}
	for i, k := range keys {
		if res.Tokens[i] != want[k] {
			t.Fatalf("row %d: got %v, want %v", i, res.Tokens[i], want[k])
		}
	}
	if res.Stats.Assigned != 0 || res.Stats.ResolvedHot != 200 {
		t.Errorf("stats = %+v, want 200 resolved from shards and none assigned", res.Stats)
	}
	if vault.calls != 0 {
		t.Errorf("vault called %d times for a batch with nothing new", vault.calls)
	}
}

// One unknown PAN is enough to need the gate, and the gate must run before the
// vault is written: no token may be minted without a confirmed standby.
func TestMissRunsTheGateBeforeTheVault(t *testing.T) {
	store := unreachableStore(t)
	hasher := newHasherClient(t)
	known := testPANs(20)
	shards, _ := knownShards(t, hasher, known)
	vault := &countingVault{}
	tok := newTokenizer(t, store, hasher, shards, vault)

	pans := append(append([][]byte{}, known...), testPAN(10_000))
	if _, err := tok.Tokenize(context.Background(), 1, pans); err == nil {
		t.Fatal("a batch with a miss succeeded with no reachable database to confirm replication")
	}
	if vault.calls != 0 {
		t.Errorf("vault written %d times before the replication gate passed", vault.calls)
	}
}

// A request with misses in every partition makes exactly one vault call,
// carrying every miss, before any index insert — and the PAN copies it handed
// over are zeroed once the batch is done, whether or not it succeeded.
//
// AllowUnreplicated skips the gate, so the batch gets as far as the first
// pan_index insert, which fails against the unreachable database. That is the
// "failure between vault and index" case: tokens wasted, none orphaned.
func TestOneVaultStorePerRequest(t *testing.T) {
	store := unreachableStore(t).AllowUnreplicated()
	hasher := newHasherClient(t)
	known := testPANs(10)
	shards, _ := knownShards(t, hasher, known)
	vault := &countingVault{}
	tok := newTokenizer(t, store, hasher, shards, vault)

	const fresh = 400
	pans := append([][]byte{}, known...)
	for i := 0; i < fresh; i++ {
		pans = append(pans, testPAN(1_000+i))
	}
	pans = append(pans, pans[len(known):len(known)+30]...) // in-batch repeats

	// Check the misses really do span every partition, or the test proves
	// nothing about per-request versus per-partition.
	keys := make([]index.Key, len(pans))
	if err := hasher.SumBatch(keys, pans); err != nil {
		t.Fatal(err)
	}
	parts := map[int]bool{}
	for _, k := range keys[len(known):] {
		parts[k.Partition(testPartitions)] = true
	}
	if len(parts) != testPartitions {
		t.Fatalf("misses cover %d of %d partitions", len(parts), testPartitions)
	}

	if _, err := tok.Tokenize(context.Background(), 1, pans); err == nil {
		t.Fatal("expected the pan_index insert to fail against the unreachable database")
	}
	if vault.calls != 1 {
		t.Fatalf("vault called %d times for one request, want 1", vault.calls)
	}
	entries := vault.entries[0]
	if len(entries) != fresh {
		t.Fatalf("the vault call carried %d entries, want the %d unique misses", len(entries), fresh)
	}
	seen := map[token.Token]bool{}
	for i, e := range entries {
		if e.Token.IsZero() || seen[e.Token] {
			t.Fatalf("entry %d has a zero or repeated token", i)
		}
		seen[e.Token] = true
		for _, b := range e.PAN {
			if b != 0 {
				t.Fatalf("entry %d's PAN copy was not zeroed after the batch", i)
			}
		}
	}
}
