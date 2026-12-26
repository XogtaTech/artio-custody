package rotatesvc_test

// The last invariant from the design's appendix:
//
//	Rotation preserves every mapping; unique violations halt the job.
//
// Skipped unless TOKENIZATION_TEST_DSN is set. See `make test-integration`.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/gcmsiv"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/shard"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/rotatesvc"
)

const partitions = 8

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TOKENIZATION_TEST_DSN")
	if dsn == "" {
		t.Skip("TOKENIZATION_TEST_DSN not set; run `make db-up`")
	}
	ctx := context.Background()

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	schema := "rot_" + sanitize(t.Name())
	if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		cleanup, err := pgxpool.New(context.Background(), dsn)
		if err == nil {
			cleanup.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
			cleanup.Close()
		}
	})

	// Both generations, from the same generator, so the bounds agree.
	if _, err := pool.Exec(ctx, pg.Schema(pg.Config{Partitions: partitions})); err != nil {
		t.Fatalf("applying v1 schema: %v", err)
	}
	if _, err := pool.Exec(ctx, pg.Schema(pg.Config{Partitions: partitions, Suffix: "_v2"})); err != nil {
		t.Fatalf("applying v2 schema: %v", err)
	}
	// The v2 generation's own watermark table collides conceptually with v1's;
	// the rotation does not use it, so drop it to keep the swap simple.
	pool.Exec(ctx, "DROP TABLE IF EXISTS delta_watermark_v2")
	return pool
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

func loadKey(t *testing.T, purpose keys.Purpose, version int, fill byte) *keys.Key {
	t.Helper()
	ring, err := keys.NewRing(purpose, false)
	if err != nil {
		t.Fatal(err)
	}
	material := make([]byte, keys.Size)
	for i := range material {
		material[i] = fill + byte(i)
	}
	k, err := ring.Load(purpose, version, material)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testPAN(i int) []byte {
	body := fmt.Sprintf("4%014d", i)
	return []byte(body + string(luhn(body)))
}

func luhn(body string) byte {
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

// seed populates the v1 generation and the vault, as a live system would.
func seed(t *testing.T, pool *pgxpool.Pool, n int, k1 *keys.Key, dek *keys.Key) ([]token.Token, [][]byte) {
	t.Helper()
	ctx := context.Background()

	h1, err := index.NewHasher(k1)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := gcmsiv.New(dek.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	tokens := make([]token.Token, n)
	if err := token.GenerateBatch(tokens); err != nil {
		t.Fatal(err)
	}
	pans := make([][]byte, n)

	hmacs := make([][]byte, n)
	toks := make([][]byte, n)
	cts := make([][]byte, n)
	for i := range tokens {
		pans[i] = testPAN(i)
		k := h1.Sum(pans[i])
		hmacs[i] = append([]byte(nil), k[:]...)
		tk := tokens[i]
		toks[i] = append([]byte(nil), tk[:]...)

		var packed [pan.PackedLen]byte
		if err := pan.Pack(&packed, pans[i]); err != nil {
			t.Fatal(err)
		}
		nonce := tokens[i].Nonce()
		cts[i] = aead.Seal(nil, nonce[:], packed[:], nil)
	}

	if _, err := pool.Exec(ctx, `
		INSERT INTO pan_index (pan_hmac, token, batch_id)
		SELECT h, t, 1 FROM unnest($1::bytea[], $2::bytea[]) AS a(h, t)`,
		hmacs, toks); err != nil {
		t.Fatalf("seeding pan_index: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO vault (token, pan_ct, dek_version)
		SELECT t, c, 1 FROM unnest($1::bytea[], $2::bytea[]) AS a(t, c)`,
		toks, cts); err != nil {
		t.Fatalf("seeding vault: %v", err)
	}
	return tokens, pans
}

func newRotator(t *testing.T, pool *pgxpool.Pool, shardDir string) (*rotatesvc.Rotator, *keys.Key) {
	t.Helper()

	dekForRotator := loadKey(t, keys.PurposeDEK, 1, 0x10)
	ks, err := rotatesvc.NewKeyset(dekForRotator)
	if err != nil {
		t.Fatal(err)
	}
	k2 := loadKey(t, keys.PurposeIndex, 2, 0x90)

	r, err := rotatesvc.New(rotatesvc.Config{
		Settled:    settled,
		Partitions: partitions,
		Workers:    4,
		BatchSize:  64,
		ShardDir:   shardDir,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),

		LockTimeout: 100 * time.Millisecond,
		RetryFor:    2 * time.Second,
	}, pool, ks, k2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Destroy() })

	// A second handle on k2's material for the test's own assertions, since
	// the rotator's copy is destroyed with it.
	return r, loadKey(t, keys.PurposeIndex, 2, 0x90)
}

func mustKeyset(t *testing.T) *rotatesvc.Keyset {
	t.Helper()
	ks, err := rotatesvc.NewKeyset(loadKey(t, keys.PurposeDEK, 1, 0x10))
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// ---------------------------------------------------------------------------

// The appendix invariant: "Rotation preserves every mapping."
//
// Every card that had a token before must have the same token after, reachable
// through its new index value. A rotation that loses one mapping means that
// card gets a second token on its next appearance — silently, because nothing
// downstream can tell.
func TestRotationPreservesEveryMapping(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	k1 := loadKey(t, keys.PurposeIndex, 1, 0x20)
	dek := loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()

	const n = 800
	tokens, pans := seed(t, pool, n, k1, dek)

	shardDir := t.TempDir()
	r, k2 := newRotator(t, pool, shardDir)
	defer k2.Destroy()

	watermark, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if watermark != int64(n) {
		t.Fatalf("watermark = %d, want %d", watermark, n)
	}

	stats, err := r.Build(ctx, watermark)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if stats.Rows != int64(n) {
		t.Fatalf("built %d rows, want %d", stats.Rows, n)
	}

	// The gate must pass before anything is swapped.
	rep, err := r.Verify(ctx, 100)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !rep.Verified {
		t.Fatalf("verification failed: %v", rep.Mismatch)
	}
	t.Logf("v1 %s", rep.V1)
	t.Logf("v2 %s", rep.V2)

	// Every PAN must reach its original token through the v2 index.
	h2, err := index.NewHasher(k2)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range pans {
		k := h2.Sum(p)
		var got []byte
		if err := pool.QueryRow(ctx,
			`SELECT token FROM pan_index_v2 WHERE pan_hmac = $1`, k[:]).Scan(&got); err != nil {
			t.Fatalf("PAN %d does not resolve in v2: %v", i, err)
		}
		var tok token.Token
		copy(tok[:], got)
		if tok != tokens[i] {
			t.Fatalf("PAN %d: v1 token %v, v2 token %v — the same card would get two tokens",
				i, tokens[i], tok)
		}
	}

	// And the v2 shard generation must agree with the table.
	if err := rotatesvc.PromoteShards(openedDir(t, shardDir), partitions, false); err != nil {
		t.Fatal(err)
	}
	store, err := shard.OpenStore(shardDir, shard.NewDelta(watermark))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	for i, p := range pans {
		k := h2.Sum(p)
		tok, ok := store.Lookup(k)
		if !ok {
			t.Fatalf("PAN %d is missing from the v2 shards", i)
		}
		if tok != tokens[i] {
			t.Fatalf("PAN %d: shard gives %v, want %v", i, tok, tokens[i])
		}
	}
}

// The other half of the invariant: "unique violations halt the job."
//
// Two rows whose PANs collide under k2 would make the v2 generation map two
// cards to one token. Section 10.1 is explicit that this is a hard stop and not
// a skipped row.
func TestUniqueViolationHaltsTheBuild(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	k1 := loadKey(t, keys.PurposeIndex, 1, 0x20)
	dek := loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()

	seed(t, pool, 100, k1, dek)

	// Force the collision: give two v1 rows the same PAN via the vault, so the
	// crypto pass computes the same v2 value for both.
	var firstCT []byte
	if err := pool.QueryRow(ctx,
		`SELECT pan_ct FROM vault ORDER BY token LIMIT 1`).Scan(&firstCT); err != nil {
		t.Fatal(err)
	}
	// Re-seal the same PAN under a different token so both rows decrypt to the
	// same card. The nonce is the token, so the ciphertext must be recomputed.
	aead, err := gcmsiv.New(dek.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var firstTok, secondTok []byte
	if err := pool.QueryRow(ctx,
		`SELECT token FROM vault ORDER BY token LIMIT 1`).Scan(&firstTok); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`SELECT token FROM vault ORDER BY token OFFSET 1 LIMIT 1`).Scan(&secondTok); err != nil {
		t.Fatal(err)
	}

	var ft token.Token
	copy(ft[:], firstTok)
	fnonce := ft.Nonce()
	firstPacked, err := aead.Open(nil, fnonce[:], firstCT, nil)
	if err != nil {
		t.Fatal(err)
	}
	var st token.Token
	copy(st[:], secondTok)
	snonce := st.Nonce()
	dupCT := aead.Seal(nil, snonce[:], firstPacked, nil)

	if _, err := pool.Exec(ctx,
		`UPDATE vault SET pan_ct = $1 WHERE token = $2`, dupCT, secondTok); err != nil {
		t.Fatal(err)
	}

	shardDir := t.TempDir()
	r, k2 := newRotator(t, pool, shardDir)
	defer k2.Destroy()

	watermark, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}

	_, err = r.Build(ctx, watermark)
	if err == nil {
		t.Fatal("Build completed despite two rows sharing a PAN")
	}
	if !errors.Is(err, rotatesvc.ErrUniqueViolation) {
		t.Errorf("Build = %v, want ErrUniqueViolation", err)
	}
	t.Logf("build halted as designed: %v", err)
}

// A mapping whose vault row is gone cannot be rebuilt — its PAN is
// unrecoverable, so its v2 value is uncomputable. Dropping the row silently
// would lose that card from the new generation.
func TestOrphanedMappingHaltsTheBuild(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	k1 := loadKey(t, keys.PurposeIndex, 1, 0x20)
	dek := loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()

	seed(t, pool, 50, k1, dek)
	if _, err := pool.Exec(ctx,
		`DELETE FROM vault WHERE token = (SELECT token FROM pan_index ORDER BY token_id LIMIT 1)`); err != nil {
		t.Fatal(err)
	}

	r, k2 := newRotator(t, pool, t.TempDir())
	defer k2.Destroy()

	watermark, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, watermark); !errors.Is(err, rotatesvc.ErrOrphanedMapping) {
		t.Errorf("Build = %v, want ErrOrphanedMapping", err)
	}
}

// The gate must refuse a v2 generation that is short, even by one row. Section
// 10.1: "The failure mode here is silent, so this is not optional."
func TestVerifyRefusesAnIncompleteGeneration(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	k1 := loadKey(t, keys.PurposeIndex, 1, 0x20)
	dek := loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()

	seed(t, pool, 200, k1, dek)
	r, k2 := newRotator(t, pool, t.TempDir())
	defer k2.Destroy()

	watermark, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, watermark); err != nil {
		t.Fatal(err)
	}

	// A single dropped row, exactly the "silently skipped batch" case.
	if _, err := pool.Exec(ctx,
		`DELETE FROM pan_index_v2 WHERE token_id = (SELECT min(token_id) FROM pan_index_v2)`); err != nil {
		t.Fatal(err)
	}

	rep, err := r.Verify(ctx, 50)
	if err == nil {
		t.Fatal("Verify passed a generation missing a row")
	}
	if !errors.Is(err, rotatesvc.ErrVerificationFailed) {
		t.Errorf("Verify = %v, want ErrVerificationFailed", err)
	}
	if rep.Verified {
		t.Error("report says verified despite the error")
	}
	t.Logf("gate refused: %v", rep.Mismatch)
}

// The build is resumable: an interrupted run must not redo work or duplicate
// rows on a second pass.
func TestBuildIsResumable(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	k1 := loadKey(t, keys.PurposeIndex, 1, 0x20)
	dek := loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()

	const n = 300
	tokens, pans := seed(t, pool, n, k1, dek)
	shardDir := t.TempDir()
	r, k2 := newRotator(t, pool, shardDir)
	defer k2.Destroy()

	watermark, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first, err := r.Build(ctx, watermark)
	if err != nil {
		t.Fatal(err)
	}
	if first.Rows != int64(n) {
		t.Fatalf("first pass built %d rows, want %d", first.Rows, n)
	}

	// A second pass finds everything already present.
	second, err := r.Build(ctx, watermark)
	if err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if second.Rows != 0 {
		t.Errorf("second pass rebuilt %d rows, want 0", second.Rows)
	}

	rep, err := r.Verify(ctx, 20)
	if err != nil || !rep.Verified {
		t.Errorf("verification after a resumed build failed: %v", err)
	}

	// The shards are written anew by every pass, and have to hold what an earlier
	// one loaded: a card they lack is answered "unknown".
	if err := rotatesvc.PromoteShards(openedDir(t, shardDir), partitions, false); err != nil {
		t.Fatal(err)
	}
	store, err := shard.OpenStore(shardDir, shard.NewDelta(watermark))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h2, err := index.NewHasher(k2)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range pans {
		if tok, ok := store.Lookup(h2.Sum(p)); !ok || tok != tokens[i] {
			t.Fatalf("PAN %d is not in the shards of the second pass (%v, %v)", i, tok, ok)
		}
	}
}

// The swap, and the sequence fixup that goes with it.
//
// The v2 table was loaded with explicit token_ids, so its identity sequence is
// still at 1. Without advancing it, the first assignment after the swap
// collides with an existing row and keeps colliding.
func TestSwapAdvancesTheIdentitySequence(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	k1 := loadKey(t, keys.PurposeIndex, 1, 0x20)
	dek := loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()

	const n = 150
	seed(t, pool, n, k1, dek)
	r, k2 := newRotator(t, pool, t.TempDir())
	defer k2.Destroy()

	watermark, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, watermark); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Verify(ctx, 50); err != nil {
		t.Fatal(err)
	}
	if err := r.Swap(ctx, 2*time.Second, 30*time.Second); err != nil {
		t.Fatalf("Swap: %v", err)
	}

	// pan_index is now the v2 generation, and a new assignment must get a
	// token_id above everything already there.
	h2, err := index.NewHasher(k2)
	if err != nil {
		t.Fatal(err)
	}
	fresh := h2.Sum([]byte("4999999999999991"))
	newTok, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}

	var newID int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO pan_index (pan_hmac, token, batch_id) VALUES ($1, $2, 99)
		RETURNING token_id`, fresh[:], newTok[:]).Scan(&newID); err != nil {
		t.Fatalf("assignment after the swap failed — the identity sequence was not "+
			"advanced: %v", err)
	}
	if newID <= int64(n) {
		t.Errorf("new token_id %d collides with the migrated range 1..%d", newID, n)
	}

	// And the retired generation is still there for rollback.
	var retired int64
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pan_index_v1`).Scan(&retired); err != nil {
		t.Fatalf("retired generation is missing: %v", err)
	}
	if retired != int64(n) {
		t.Errorf("retired generation holds %d rows, want %d", retired, n)
	}
}

// Rollback must put v1 back, which is what makes the swap safe to attempt.
func TestSwapRollback(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	k1 := loadKey(t, keys.PurposeIndex, 1, 0x20)
	dek := loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()

	const n = 100
	_, pans := seed(t, pool, n, k1, dek)
	r, k2 := newRotator(t, pool, t.TempDir())
	defer k2.Destroy()

	watermark, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, watermark); err != nil {
		t.Fatal(err)
	}
	if err := r.Swap(ctx, 2*time.Second, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := r.Rollback(ctx, 2*time.Second, nil); err != nil {
		t.Fatalf("Rollback: %v", err)
	}

	// A generation begun with one k_index is not continued with another, before
	// a swap or after a rollback.
	other, err := rotatesvc.New(rotatesvc.Config{Settled: settled, Partitions: partitions, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		pool, mustKeyset(t), loadKey(t, keys.PurposeIndex, 3, 0x33))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	if _, err := other.Build(ctx, watermark); err == nil || !strings.Contains(err.Error(), "begun with another k_index") {
		t.Errorf("err = %v, want a refusal of another k_index", err)
	}

	// pan_index must answer under k1 again.
	h1, err := index.NewHasher(k1)
	if err != nil {
		t.Fatal(err)
	}
	k := h1.Sum(pans[0])
	var got []byte
	if err := pool.QueryRow(ctx,
		`SELECT token FROM pan_index WHERE pan_hmac = $1`, k[:]).Scan(&got); err != nil {
		t.Fatalf("v1 does not answer after rollback: %v", err)
	}

	// And v2 is back under its own name, ready for another attempt.
	var v2Rows int64
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pan_index_v2`).Scan(&v2Rows); err != nil {
		t.Fatalf("v2 generation is missing after rollback: %v", err)
	}
	if v2Rows != int64(n) {
		t.Errorf("v2 holds %d rows after rollback, want %d", v2Rows, n)
	}
}

// The smoke test at B5 must pass against the live generation after a swap, and
// fail if the swap did not actually happen.
func TestSmokeTest(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	k1 := loadKey(t, keys.PurposeIndex, 1, 0x20)
	dek := loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()

	seed(t, pool, 120, k1, dek)
	r, k2 := newRotator(t, pool, t.TempDir())
	defer k2.Destroy()

	watermark, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, watermark); err != nil {
		t.Fatal(err)
	}

	// Before the swap the live table still answers under k1, so a smoke test
	// against k2 must fail.
	if err := r.SmokeTest(ctx, 20); err == nil {
		t.Error("smoke test passed before the swap; it is not testing anything")
	}

	if err := r.Swap(ctx, 2*time.Second, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := r.SmokeTest(ctx, 20); err != nil {
		t.Errorf("smoke test failed after a good swap: %v", err)
	}
}

// Shard promotion must be all-or-nothing. A half-promoted generation answers
// "not found" for the missing partitions, which mints duplicates.
func TestShardPromotionRefusesAPartialGeneration(t *testing.T) {
	dir := t.TempDir()
	for p := 0; p < partitions-1; p++ {
		w, err := shard.Create(shard.ShardPath(dir, p, partitions)+".v2",
			shard.CreateOptions{Partition: p, Partitions: partitions})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := rotatesvc.PromoteShards(openedDir(t, dir), partitions, false); err == nil {
		t.Error("promoted a generation missing a partition")
	}
}

// The rotator is the one component that deliberately holds both keys, so it
// must refuse anything that is not what it asked for.
func TestKeysetRefusesIndexKey(t *testing.T) {
	k := loadKey(t, keys.PurposeIndex, 1, 0x20)
	defer k.Destroy()
	if _, err := rotatesvc.NewKeyset(k); err == nil {
		t.Error("NewKeyset accepted k_index as a DEK")
	}
}

func TestRotatorRefusesDEKAsK2(t *testing.T) {
	dek := loadKey(t, keys.PurposeDEK, 1, 0x10)
	ks, err := rotatesvc.NewKeyset(dek)
	if err != nil {
		t.Fatal(err)
	}
	defer ks.Destroy()

	wrong := loadKey(t, keys.PurposeDEK, 2, 0x50)
	defer wrong.Destroy()

	if _, err := rotatesvc.New(rotatesvc.Config{Settled: settled, Partitions: partitions}, nil, ks, wrong); err == nil {
		t.Error("New accepted a DEK as k2")
	}
}

// Both keys must be gone when the job ends. This process is the only one that
// ever holds the combination.
func TestDestroyZeroizesBothKeys(t *testing.T) {
	dek := loadKey(t, keys.PurposeDEK, 1, 0x10)
	ks, err := rotatesvc.NewKeyset(dek)
	if err != nil {
		t.Fatal(err)
	}
	k2 := loadKey(t, keys.PurposeIndex, 2, 0x90)

	r, err := rotatesvc.New(rotatesvc.Config{Settled: settled, Partitions: partitions},
		&pgxpool.Pool{}, ks, k2)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}

	for name, k := range map[string]*keys.Key{"DEK": dek, "k2": k2} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s was not destroyed", name)
				}
			}()
			_ = k.Bytes()
		}()
	}
}

// settled is a standby that confirms commits and will have them after a failover.
func settled(context.Context) error { return nil }

func openedDir(t *testing.T, dir string) *shard.Dir {
	t.Helper()
	d, err := shard.OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}
