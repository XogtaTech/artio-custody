package batch_test

// Rotation step A2, from section 10.1:
//
//	Enable dual-write — new assignments write HMAC(k1, PAN) and HMAC(k2, PAN).
//	Cheap: the PAN is in hand at assignment time, no vault read.
//
// Without this a rotation has to run against a quiesced system. With it, Phase A
// is what the design says it is: online, with full rollback available
// throughout.

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/snook-custody/core/index"
	"github.com/xogtatech/snook-custody/core/keys"
	"github.com/xogtatech/snook-custody/core/pg"
	"github.com/xogtatech/snook-custody/core/shard"
	"github.com/xogtatech/snook-custody/tokenizesvc/batch"
	"github.com/xogtatech/snook-custody/tokenizesvc/pgstore"
)

// dualHarness is newHarness with dual-write enabled and a second generation in
// the schema.
type dualHarness struct {
	pool *pgxpool.Pool
	tok  *batch.Tokenizer
	k2   *index.Hasher
}

func newDualHarness(t *testing.T) *dualHarness {
	t.Helper()
	pool := newPool(t)
	ctx := context.Background()

	// The generation being built, alongside the live one.
	if _, err := pool.Exec(ctx, pg.Schema(pg.Config{Partitions: testPartitions, Suffix: "_v2"})); err != nil {
		t.Fatalf("applying v2 schema: %v", err)
	}
	pool.Exec(ctx, "DROP TABLE IF EXISTS delta_watermark_v2")

	store, err := pgstore.New(pool, pgstore.Config{Partitions: testPartitions})
	if err != nil {
		t.Fatal(err)
	}
	store = store.AllowUnreplicated()

	dir := t.TempDir()
	var readers []*shard.Reader
	for p := 0; p < testPartitions; p++ {
		w, err := shard.Create(shard.ShardPath(dir, p, testPartitions),
			shard.CreateOptions{Partition: p, Partitions: testPartitions})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		r, err := shard.Open(shard.ShardPath(dir, p, testPartitions))
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, r)
	}
	shards, err := shard.NewStore(readers, shard.NewDelta(0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shards.Close() })

	// The new k_index generation.
	ring, err := keys.NewRing(keys.PurposeIndex, false)
	if err != nil {
		t.Fatal(err)
	}
	material := make([]byte, keys.Size)
	for i := range material {
		material[i] = byte(0xB0 + i)
	}
	k2key, err := ring.Load(keys.PurposeIndex, 2, material)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k2key.Destroy() })
	k2, err := index.NewHasher(k2key)
	if err != nil {
		t.Fatal(err)
	}

	hmac := newHasherClient(t)
	hmac.h2 = k2.Clone()

	tok, err := batch.New(batch.Config{
		Partitions:          testPartitions,
		Workers:             4,
		DualWriteTable:      "pan_index_v2",
		DualWriteKeyVersion: 2,
		Logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, hmac, store, shards, newPGVault(t, pool))
	if err != nil {
		t.Fatal(err)
	}

	return &dualHarness{pool: pool, tok: tok, k2: k2}
}

// The property the verification gate depends on: both generations hold the same
// mappings, with the same token_ids and the same tokens.
func TestDualWriteKeepsGenerationsInLockstep(t *testing.T) {
	h := newDualHarness(t)
	ctx := context.Background()
	pans := testPANs(400)

	res, err := h.tok.Tokenize(ctx, 1, pans)
	if err != nil {
		t.Fatalf("Tokenize: %v", err)
	}
	if res.Stats.Assigned != len(pans) {
		t.Fatalf("assigned %d, want %d", res.Stats.Assigned, len(pans))
	}

	// This is precisely what rotatesvc.Verify compares at B3.
	var (
		c1, c2 int64
		s1, s2 int64
		d1, d2 int64
	)
	if err := h.pool.QueryRow(ctx,
		`SELECT count(*), coalesce(sum(token_id),0), count(DISTINCT token) FROM pan_index`).
		Scan(&c1, &s1, &d1); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(ctx,
		`SELECT count(*), coalesce(sum(token_id),0), count(DISTINCT token) FROM pan_index_v2`).
		Scan(&c2, &s2, &d2); err != nil {
		t.Fatal(err)
	}
	if c1 != c2 || s1 != s2 || d1 != d2 {
		t.Fatalf("generations diverged: v1 (%d, %d, %d) vs v2 (%d, %d, %d)",
			c1, s1, d1, c2, s2, d2)
	}

	// And each PAN reaches the same token through the new index values.
	for i, p := range pans {
		k := h.k2.Sum(p)
		var got []byte
		if err := h.pool.QueryRow(ctx,
			`SELECT token FROM pan_index_v2 WHERE pan_hmac = $1`, k[:]).Scan(&got); err != nil {
			t.Fatalf("PAN %d is absent from the generation being built: %v", i, err)
		}
		tok := res.Tokens[i]
		if string(got) != string(tok[:]) {
			t.Fatalf("PAN %d: live gives %v, v2 gives %x", i, tok, got)
		}
	}
}

// A repeated batch must not duplicate rows in either generation.
func TestDualWriteIsIdempotent(t *testing.T) {
	h := newDualHarness(t)
	ctx := context.Background()
	pans := testPANs(150)

	for i := 0; i < 3; i++ {
		if _, err := h.tok.Tokenize(ctx, int64(i+1), pans); err != nil {
			t.Fatalf("batch %d: %v", i, err)
		}
	}

	var v1, v2 int64
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM pan_index`).Scan(&v1); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM pan_index_v2`).Scan(&v2); err != nil {
		t.Fatal(err)
	}
	if v1 != int64(len(pans)) || v2 != int64(len(pans)) {
		t.Errorf("after three identical batches: v1 has %d rows, v2 has %d, want %d each",
			v1, v2, len(pans))
	}
}

// Rows assigned after the watermark are exactly what dual-write exists to
// cover. Without it they would be missing from the generation being built and
// the gate would refuse to swap.
func TestDualWriteCoversPostWatermarkAssignments(t *testing.T) {
	h := newDualHarness(t)
	ctx := context.Background()

	// The bulk build's boundary.
	if _, err := h.tok.Tokenize(ctx, 1, testPANs(100)); err != nil {
		t.Fatal(err)
	}
	var watermark int64
	if err := h.pool.QueryRow(ctx, `SELECT max(token_id) FROM pan_index`).Scan(&watermark); err != nil {
		t.Fatal(err)
	}

	// Assignments that arrive while the crypto pass is running.
	later := make([][]byte, 50)
	for i := range later {
		later[i] = testPAN(1000 + i)
	}
	if _, err := h.tok.Tokenize(ctx, 2, later); err != nil {
		t.Fatal(err)
	}

	var above int64
	if err := h.pool.QueryRow(ctx,
		`SELECT count(*) FROM pan_index_v2 WHERE token_id > $1`, watermark).Scan(&above); err != nil {
		t.Fatal(err)
	}
	if above != int64(len(later)) {
		t.Errorf("the generation being built holds %d of %d post-watermark assignments",
			above, len(later))
	}
}

// Half a configuration is worse than none: a table with no key version would be
// written with the live generation's index values.
func TestDualWriteRefusesHalfAConfiguration(t *testing.T) {
	pool := newPool(t)
	store, err := pgstore.New(pool, pgstore.Config{Partitions: testPartitions})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	var readers []*shard.Reader
	for p := 0; p < testPartitions; p++ {
		w, err := shard.Create(shard.ShardPath(dir, p, testPartitions),
			shard.CreateOptions{Partition: p, Partitions: testPartitions})
		if err != nil {
			t.Fatal(err)
		}
		w.Close()
		r, _ := shard.Open(shard.ShardPath(dir, p, testPartitions))
		readers = append(readers, r)
	}
	shards, err := shard.NewStore(readers, shard.NewDelta(0))
	if err != nil {
		t.Fatal(err)
	}
	defer shards.Close()

	for _, cfg := range []batch.Config{
		{Partitions: testPartitions, DualWriteTable: "pan_index_v2"},
		{Partitions: testPartitions, DualWriteKeyVersion: 2},
	} {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		if _, err := batch.New(cfg, newHasherClient(t), store, shards, newPGVault(t, pool)); err == nil {
			t.Errorf("New accepted a half-configured dual-write: %+v", cfg)
		}
	}
}
