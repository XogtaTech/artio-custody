package batch_test

// Integration tests for the file path, against a live Postgres.
//
// They are skipped unless TOKENIZATION_TEST_DSN is set:
//
//	make db-up
//	TOKENIZATION_TEST_DSN='postgres://postgres:dev@localhost:55533/tokenization' \
//	  go test ./tokenizesvc/... -race
//
// or simply `make test-integration`.
//
// What is exercised here is the appendix's list of invariants worth testing.
// Most of them cannot be checked without a real database, because the
// mechanisms being tested are the unique constraint and ON CONFLICT.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/fault"
	"github.com/xogtatech/artio-custody/core/gcmsiv"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/shard"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/batch"
	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
)

const testPartitions = 8

func dsn(t *testing.T) string {
	t.Helper()
	d := os.Getenv("TOKENIZATION_TEST_DSN")
	if d == "" {
		t.Skip("TOKENIZATION_TEST_DSN not set; run `make db-up` and see this file's comment")
	}
	return d
}

// newPool gives each test its own schema, so they neither collide nor depend on
// execution order.
func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()

	pool, err := pgxpool.New(ctx, dsn(t))
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	t.Cleanup(pool.Close)

	schema := fmt.Sprintf("test_%s", sanitize(t.Name()))
	if _, err := pool.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
		t.Fatalf("dropping schema: %v", err)
	}
	if _, err := pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("creating schema: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
	})

	// search_path per connection, so the generated DDL lands in the test's own
	// schema without the generator needing to know about schemas.
	cfg := pool.Config().Copy()
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	scoped, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("reconnecting with search_path: %v", err)
	}
	t.Cleanup(scoped.Close)

	if _, err := scoped.Exec(ctx, pg.Schema(pg.Config{Partitions: testPartitions})); err != nil {
		t.Fatalf("applying schema: %v", err)
	}
	return scoped
}

func sanitize(name string) string {
	out := make([]byte, 0, len(name))
	for i := 0; i < len(name) && i < 40; i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c+32)
		default:
			out = append(out, '_')
		}
	}
	return string(out)
}

// hasherClient satisfies batch.HMACClient in-process.
//
// The real deployment puts hmacsvc behind a unix socket — section 4's isolation
// of the key from the parsers — and that path has its own end-to-end tests.
// Here the concern is the batch pipeline, so the extra process would only add
// moving parts.
type hasherClient struct {
	mu sync.Mutex
	h  *index.Hasher

	// h2 is the rotation's new k_index version, set only by the dual-write
	// tests.
	h2 *index.Hasher
}

func newHasherClient(t *testing.T) *hasherClient {
	t.Helper()
	ring, err := keys.NewRing(keys.PurposeIndex, false)
	if err != nil {
		t.Fatal(err)
	}
	material := make([]byte, keys.Size)
	for i := range material {
		material[i] = byte(i + 7)
	}
	k, err := ring.Load(keys.PurposeIndex, 1, material)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Destroy() })

	h, err := index.NewHasher(k)
	if err != nil {
		t.Fatal(err)
	}
	return &hasherClient{h: h}
}

func (c *hasherClient) SumBatch(dst []index.Key, pans [][]byte) error {
	return c.SumBatchVersions(dst, nil, pans, 0, 0)
}

// SumBatchVersions stands in for the HMAC service serving two k_index versions
// during a rotation. The second hasher is only set by the dual-write tests.
func (c *hasherClient) SumBatchVersions(dstA, dstB []index.Key, pans [][]byte, keyA, keyB uint16) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.h.SumBatch(dstA, pans); err != nil {
		return err
	}
	if dstB == nil {
		return nil
	}
	if c.h2 == nil {
		return fmt.Errorf("hasherClient: asked for key version %d with no second hasher", keyB)
	}
	return c.h2.SumBatch(dstB, pans)
}

// pgVault is a stand-in for the vault service that nonetheless does the real
// work: it seals the PAN under a DEK with nonce = token and writes it to the
// vault table. That makes the vault's PRIMARY KEY (token) a live constraint in
// these tests, which is where the global no-token-twice invariant lives.
type pgVault struct {
	pool *pgxpool.Pool
	aead *gcmsiv.AEAD
}

func newPGVault(t *testing.T, pool *pgxpool.Pool) *pgVault {
	t.Helper()
	ring, err := keys.NewRing(keys.PurposeDEK, false)
	if err != nil {
		t.Fatal(err)
	}
	material := make([]byte, keys.Size)
	for i := range material {
		material[i] = byte(200 - i)
	}
	k, err := ring.Load(keys.PurposeDEK, 1, material)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Destroy() })

	aead, err := gcmsiv.New(k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return &pgVault{pool: pool, aead: aead}
}

func (v *pgVault) Store(ctx context.Context, entries []batch.VaultEntry) error {
	// The double stands in for the vault service, so it honours the same fault
	// point. Without the faultinject tag this is a no-op, so the ordinary
	// integration tests are unaffected.
	if err := fault.Point(fault.VaultAfterSeal); err != nil {
		return err
	}

	tokens := make([][]byte, len(entries))
	cts := make([][]byte, len(entries))

	for i, e := range entries {
		var packed [pan.PackedLen]byte
		if err := pan.Pack(&packed, e.PAN); err != nil {
			return err
		}
		nonce := e.Token.Nonce()
		ct := v.aead.Seal(nil, nonce[:], packed[:], nil)
		clear(packed[:])

		tok := e.Token
		tokens[i] = tok[:]
		cts[i] = ct
	}

	_, err := v.pool.Exec(ctx, `
		INSERT INTO vault (token, pan_ct, dek_version)
		SELECT t, c, 1 FROM unnest($1::bytea[], $2::bytea[]) AS a(t, c)`,
		tokens, cts)
	return err
}

// decrypt reverses the vault, so tests can prove a token really does map back
// to the card it was issued for.
func (v *pgVault) decrypt(ctx context.Context, tok token.Token) ([]byte, error) {
	var ct []byte
	if err := v.pool.QueryRow(ctx,
		`SELECT pan_ct FROM vault WHERE token = $1`, tok[:]).Scan(&ct); err != nil {
		return nil, err
	}
	nonce := tok.Nonce()
	packed, err := v.aead.Open(nil, nonce[:], ct, nil)
	if err != nil {
		return nil, err
	}
	var arr [pan.PackedLen]byte
	copy(arr[:], packed)
	return pan.Unpack(nil, &arr)
}

// harness wires up a complete tokenizer over a fresh database and shard dir.
type harness struct {
	pool  *pgxpool.Pool
	store *pgstore.Store
	vault *pgVault
	shard *shard.Store
	tok   *batch.Tokenizer
	dir   string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pool := newPool(t)

	// The development database is a single primary, so the replication gate
	// has nothing to confirm. Section 9 allows exactly this for the initial
	// load; TestReplicationGate covers the gate itself.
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

	vault := newPGVault(t, pool)
	tok, err := batch.New(batch.Config{
		Partitions: testPartitions,
		Workers:    4,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, newHasherClient(t), store, shards, vault)
	if err != nil {
		t.Fatal(err)
	}

	return &harness{pool: pool, store: store, vault: vault, shard: shards, tok: tok, dir: dir}
}

// testPAN generates one distinct valid PAN for an index.
func testPAN(i int) []byte {
	body := fmt.Sprintf("4%014d", i)
	return []byte(body + string(luhnCheckDigit(body)))
}

// testPANs generates n distinct valid PANs.
func testPANs(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		body := fmt.Sprintf("4%014d", i)
		out[i] = []byte(body + string(luhnCheckDigit(body)))
	}
	return out
}

func luhnCheckDigit(body string) byte {
	sum, double := 0, true
	for i := len(body) - 1; i >= 0; i-- {
		d := int(body[i] - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return byte('0' + (10-sum%10)%10)
}

// ---------------------------------------------------------------------------

// Appendix: "Same PAN always yields the same token, across restarts,
// compactions and rotations."
func TestSamePANSameToken(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(500)

	first, err := h.tok.Tokenize(ctx, 1, pans)
	if err != nil {
		t.Fatal(err)
	}
	if first.Stats.Assigned != len(pans) {
		t.Fatalf("first batch assigned %d, want %d", first.Stats.Assigned, len(pans))
	}

	// Second batch, same PANs. Everything must resolve from the delta, and to
	// the same tokens.
	second, err := h.tok.Tokenize(ctx, 2, pans)
	if err != nil {
		t.Fatal(err)
	}
	if second.Stats.Assigned != 0 {
		t.Errorf("second batch assigned %d new tokens, want 0", second.Stats.Assigned)
	}
	if second.Stats.ResolvedHot != len(pans) {
		t.Errorf("second batch resolved %d from the lookup structure, want %d",
			second.Stats.ResolvedHot, len(pans))
	}
	for i := range pans {
		if first.Tokens[i] != second.Tokens[i] {
			t.Fatalf("PAN %d: first batch gave %v, second gave %v",
				i, first.Tokens[i], second.Tokens[i])
		}
	}

	// And in a different order, to prove nothing depends on position.
	shuffled := make([][]byte, len(pans))
	want := make(map[string]token.Token, len(pans))
	for i, p := range pans {
		shuffled[len(pans)-1-i] = p
		want[string(p)] = first.Tokens[i]
	}
	third, err := h.tok.Tokenize(ctx, 3, shuffled)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range shuffled {
		if third.Tokens[i] != want[string(p)] {
			t.Fatalf("reordered batch changed the token for PAN %q", p)
		}
	}
}

// Appendix: "No PAN ever receives two tokens — intra-batch dedupe and
// ON CONFLICT both exercised."
//
// This is the intra-batch half: the same new PAN appearing many times in one
// file must be assigned once and fanned back out.
func TestIntraBatchDeduplication(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	unique := testPANs(50)
	var pans [][]byte
	for rep := 0; rep < 40; rep++ {
		for _, p := range unique {
			pans = append(pans, p)
		}
	}

	res, err := h.tok.Tokenize(ctx, 1, pans)
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Rows != 2000 {
		t.Fatalf("rows = %d, want 2000", res.Stats.Rows)
	}
	if res.Stats.UniquePANs != 50 {
		t.Fatalf("unique = %d, want 50", res.Stats.UniquePANs)
	}
	if res.Stats.Assigned != 50 {
		t.Fatalf("assigned %d tokens for 50 distinct PANs", res.Stats.Assigned)
	}

	// Every occurrence of a PAN must carry the same token.
	byPAN := make(map[string]token.Token)
	for i, p := range pans {
		got := res.Tokens[i]
		if prev, seen := byPAN[string(p)]; seen && prev != got {
			t.Fatalf("PAN %q got both %v and %v in one batch", p, prev, got)
		}
		byPAN[string(p)] = got
	}

	// And the database agrees there are exactly 50 rows.
	var rows int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM pan_index`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 50 {
		t.Errorf("pan_index holds %d rows for 50 distinct PANs", rows)
	}
}

// The concurrency half of the same invariant. Several batches racing on the
// same new PANs must converge on one token each, via ON CONFLICT DO NOTHING
// plus a re-select.
func TestConcurrentBatchesConverge(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(300)

	const workers = 6
	results := make([]*batch.Result, workers)
	errs := make([]error, workers)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			results[w], errs[w] = h.tok.Tokenize(ctx, int64(w+1), pans)
		}(w)
	}
	wg.Wait()

	for w, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", w, err)
		}
	}

	// Every worker must have got identical tokens.
	for w := 1; w < workers; w++ {
		for i := range pans {
			if results[w].Tokens[i] != results[0].Tokens[i] {
				t.Fatalf("PAN %d: worker 0 got %v, worker %d got %v",
					i, results[0].Tokens[i], w, results[w].Tokens[i])
			}
		}
	}

	// Exactly one row per PAN survived the race.
	var rows int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM pan_index`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != len(pans) {
		t.Errorf("pan_index holds %d rows for %d distinct PANs", rows, len(pans))
	}

	// Across all workers, exactly len(pans) assignments happened in total.
	total := 0
	for _, r := range results {
		total += r.Stats.Assigned
	}
	if total != len(pans) {
		t.Errorf("workers assigned %d tokens in total for %d PANs", total, len(pans))
	}
}

// Appendix: "No token is ever assigned to two PANs — UNIQUE(token) holds under
// concurrent load."
func TestNoTokenAssignedTwice(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	for b := 0; b < 5; b++ {
		pans := testPANs(400)
		for i := range pans {
			// Distinct PANs per batch.
			body := fmt.Sprintf("4%d%013d", b+1, i)
			pans[i] = []byte(body + string(luhnCheckDigit(body)))
		}
		if _, err := h.tok.Tokenize(ctx, int64(b+1), pans); err != nil {
			t.Fatal(err)
		}
	}

	var total, distinct int
	if err := h.pool.QueryRow(ctx,
		`SELECT count(*), count(DISTINCT token) FROM pan_index`).Scan(&total, &distinct); err != nil {
		t.Fatal(err)
	}
	if total != distinct {
		t.Errorf("%d rows carry only %d distinct tokens", total, distinct)
	}

	// The vault's primary key is the global backstop, so its row count must
	// match too.
	var vaultRows int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM vault`).Scan(&vaultRows); err != nil {
		t.Fatal(err)
	}
	if vaultRows != total {
		t.Errorf("vault holds %d rows for %d mappings", vaultRows, total)
	}
}

// The round trip the whole platform exists for: a token must decrypt back to
// the card it was issued for, and to no other.
func TestTokenRoundTripsThroughVault(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	pans := [][]byte{
		[]byte("400000000002"),        // MinLen
		[]byte("4111111111111111"),    // 16
		[]byte("378282246310005"),     // 15
		[]byte("4111111111111111110"), // MaxLen
	}
	res, err := h.tok.Tokenize(ctx, 1, pans)
	if err != nil {
		t.Fatal(err)
	}

	for i, want := range pans {
		got, err := h.vault.decrypt(ctx, res.Tokens[i])
		if err != nil {
			t.Fatalf("PAN %d: decrypt: %v", i, err)
		}
		if string(got) != string(want) {
			t.Errorf("PAN %d round tripped to %q, want %q", i, got, want)
		}
	}
}

// Section 3: shuffling rows must produce decrypt failures rather than another
// card's PAN. The nonce is the token, and RFC 8452 folds it into tag derivation.
func TestVaultRowsAreBoundToTheirToken(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	res, err := h.tok.Tokenize(ctx, 1, testPANs(2))
	if err != nil {
		t.Fatal(err)
	}

	// Swap the two ciphertexts.
	if _, err := h.pool.Exec(ctx, `
		UPDATE vault v SET pan_ct = other.pan_ct
		FROM (SELECT token, pan_ct FROM vault) other
		WHERE v.token = $1 AND other.token = $2`,
		res.Tokens[0][:], res.Tokens[1][:]); err != nil {
		t.Fatal(err)
	}

	if got, err := h.vault.decrypt(ctx, res.Tokens[0]); err == nil {
		t.Errorf("a shuffled vault row decrypted to %q instead of failing", got)
	}
}

// Appendix: "Delta reconstructs exactly from Postgres after an unclean restart;
// watermark is never ahead of committed rows."
//
// core/shard tests the mechanism against an in-memory source. This tests it
// against the real query, which is where a wrong watermark or a missed row
// would actually come from.
func TestDeltaReconstructsFromPostgres(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(400)

	res, err := h.tok.Tokenize(ctx, 1, pans)
	if err != nil {
		t.Fatal(err)
	}

	// The crash. The delta was memory; it is gone. Postgres is not.
	watermark, err := h.store.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if watermark != 0 {
		t.Fatalf("watermark = %d before any compaction, want 0", watermark)
	}

	rebuilt := shard.NewDelta(watermark)
	if err := rebuilt.Rebuild(h.store, watermark); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	if rebuilt.Len() != len(pans) {
		t.Fatalf("rebuilt delta holds %d mappings, want %d", rebuilt.Len(), len(pans))
	}

	// Every token must come back identical. A single missing mapping means
	// that card silently gets a second token on its next appearance.
	hasher := newHasherClient(t)
	gotKeys := make([]index.Key, len(pans))
	if err := hasher.SumBatch(gotKeys, pans); err != nil {
		t.Fatal(err)
	}
	for i, k := range gotKeys {
		tok, ok := rebuilt.Get(k)
		if !ok {
			t.Fatalf("PAN %d lost across the restart", i)
		}
		if tok != res.Tokens[i] {
			t.Fatalf("PAN %d came back as %v, want %v", i, tok, res.Tokens[i])
		}
	}
}

// A watermark that moves forward past what the shards contain drops mappings
// out of the lookup structure entirely.
func TestWatermarkOnlyMovesForward(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	if _, err := h.tok.Tokenize(ctx, 1, testPANs(100)); err != nil {
		t.Fatal(err)
	}
	maxID, err := h.store.MaxTokenID(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if err := h.store.AdvanceWatermark(ctx, maxID); err != nil {
		t.Fatal(err)
	}
	got, err := h.store.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != maxID {
		t.Fatalf("watermark = %d, want %d", got, maxID)
	}

	if err := h.store.AdvanceWatermark(ctx, maxID-10); err == nil {
		t.Error("AdvanceWatermark moved the watermark backwards")
	}
}

// After compaction the mappings must resolve from the shards alone, with an
// empty delta — the "shards ∪ delta" union holding with one side emptied.
func TestCompactionPreservesResolution(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(600)

	res, err := h.tok.Tokenize(ctx, 1, pans)
	if err != nil {
		t.Fatal(err)
	}

	// The full sequence: write, rename into place, reopen, then record the
	// watermark in Postgres.
	newDir := t.TempDir()
	watermark, err := h.shard.CompactAndRecord(ctx, newDir, h.store)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := h.store.Watermark(ctx); err != nil || got != watermark {
		t.Fatalf("Postgres watermark = %d (%v), want %d", got, err, watermark)
	}
	// The live store now resolves from the new shards alone.
	if n := h.shard.Delta().Len(); n != 0 {
		t.Fatalf("live delta holds %d after compaction, want 0", n)
	}

	// Reopen with an empty delta, as a restart after compaction would.
	compacted, err := shard.OpenStore(newDir, shard.NewDelta(watermark))
	if err != nil {
		t.Fatal(err)
	}
	defer compacted.Close()

	if compacted.Delta().Len() != 0 {
		t.Fatalf("delta holds %d after compaction, want 0", compacted.Delta().Len())
	}

	hasher := newHasherClient(t)
	gotKeys := make([]index.Key, len(pans))
	if err := hasher.SumBatch(gotKeys, pans); err != nil {
		t.Fatal(err)
	}
	for i, k := range gotKeys {
		tok, ok := compacted.Lookup(k)
		if !ok {
			t.Fatalf("PAN %d not found after compaction", i)
		}
		if tok != res.Tokens[i] {
			t.Fatalf("PAN %d resolved to %v after compaction, want %v", i, tok, res.Tokens[i])
		}
	}
}

// Section 9's hard gate. On a single primary with no synchronous standby, a
// store that has not opted out must refuse to assign.
func TestReplicationGateRefusesWithoutStandby(t *testing.T) {
	pool := newPool(t)
	gated, err := pgstore.New(pool, pgstore.Config{Partitions: testPartitions})
	if err != nil {
		t.Fatal(err)
	}

	status, err := gated.ReplicationStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("replication: %s", status.Explain())

	err = gated.RequireSynchronousReplication(context.Background())
	if status.Enforcing() {
		// The developer is running against the replica compose topology.
		if err != nil {
			t.Errorf("gate refused despite a sync standby: %v", err)
		}
		return
	}
	if err == nil {
		t.Error("the gate allowed assignment with no synchronous standby")
	}
	if !gated.ReplicationGateEnabled() {
		t.Error("ReplicationGateEnabled is false on a store that never opted out")
	}
	// And the opt-out, used by the initial load and the dev database, works.
	if err := gated.AllowUnreplicated().RequireSynchronousReplication(context.Background()); err != nil {
		t.Errorf("AllowUnreplicated still refused: %v", err)
	}
}

// A malformed row must fail the batch before anything is assigned, rather than
// being skipped — a silently dropped row is a card with no token downstream.
func TestMalformedRowFailsTheBatchWithoutAssigning(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	pans := testPANs(10)
	pans[4] = []byte("41111x1111111111")

	if _, err := h.tok.Tokenize(ctx, 1, pans); err == nil {
		t.Fatal("Tokenize accepted a malformed PAN")
	}

	var rows int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM pan_index`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Errorf("%d rows were assigned despite the batch failing", rows)
	}
}

// The error must identify the row without quoting the PAN.
func TestErrorsDoNotLeakPANs(t *testing.T) {
	h := newHarness(t)

	pans := testPANs(3)
	// A non-digit is what makes this malformed. A wrong check digit would not
	// be, since RequireLuhn is off by default.
	bad := "4111999988887777x"
	pans[1] = []byte(bad)

	_, err := h.tok.Tokenize(context.Background(), 1, pans)
	if err == nil {
		t.Fatal("expected an error")
	}
	if got := err.Error(); contains(got, bad) || contains(got, bad[:9]) {
		t.Errorf("error message contains PAN material: %q", got)
	}
	if !contains(err.Error(), "row 1") {
		t.Errorf("error does not identify the row: %q", err.Error())
	}
}

func contains(haystack, needle string) bool {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

func TestEmptyBatch(t *testing.T) {
	h := newHarness(t)
	res, err := h.tok.Tokenize(context.Background(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tokens) != 0 || res.Stats.Rows != 0 {
		t.Errorf("empty batch produced %d tokens", len(res.Tokens))
	}
}
