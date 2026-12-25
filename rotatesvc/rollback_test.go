package rotatesvc_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/gcmsiv"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/rotatesvc"
)

// assign gives a card a token the way the tokenize service does: sealed into the
// vault first, then into an index under its key.
func assign(t *testing.T, pool *pgxpool.Pool, table string, h *index.Hasher, dek *keys.Key, card []byte) token.Token {
	t.Helper()
	ctx := context.Background()
	tok, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}
	aead, err := gcmsiv.New(dek.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var packed [pan.PackedLen]byte
	if err := pan.Pack(&packed, card); err != nil {
		t.Fatal(err)
	}
	nonce := tok.Nonce()
	if _, err := pool.Exec(ctx, `INSERT INTO vault (token, pan_ct, dek_version) VALUES ($1, $2, 1)`,
		tok[:], aead.Seal(nil, nonce[:], packed[:], nil)); err != nil {
		t.Fatal(err)
	}
	k := h.Sum(card)
	if _, err := pool.Exec(ctx, `INSERT INTO `+table+` (pan_hmac, token, batch_id) VALUES ($1, $2, 9)`, k[:], tok[:]); err != nil {
		t.Fatal(err)
	}
	return tok
}

func tokenOf(t *testing.T, pool *pgxpool.Pool, h *index.Hasher, card []byte) (tok token.Token, ok bool) {
	t.Helper()
	k := h.Sum(card)
	var raw []byte
	if err := pool.QueryRow(context.Background(), `SELECT token FROM pan_index WHERE pan_hmac = $1`, k[:]).Scan(&raw); err != nil {
		return tok, false
	}
	copy(tok[:], raw)
	return tok, true
}

// A card first seen after the swap has a token under the new key alone. Rolled
// back, it must keep it: a card has one token, whichever way a rotation ends.
func TestRollbackKeepsTheTokensGivenSinceTheSwap(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	k1, dek := loadKey(t, keys.PurposeIndex, 1, 0x20), loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()
	const n = 100
	tokens, pans := seed(t, pool, n, k1, dek)
	r, k2 := newRotator(t, pool, "")
	defer k2.Destroy()
	h1, err := index.NewHasher(k1)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := index.NewHasher(k2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, n); err != nil {
		t.Fatal(err)
	}
	if err := r.Swap(ctx, 2*time.Second, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	// What a swap by an earlier release could leave: a request that failed between its
	// two writes, so that the old index has the card and the new one does not. Its token
	// was given to nobody, and its token_id is the next one the new index will use.
	half := testPAN(5000)
	neverGiven := assign(t, pool, "pan_index_v1", h1, dek, half)
	var since string
	if err := pool.QueryRow(ctx, `SELECT obj_description('pan_index_v1'::regclass, 'pg_class')`).Scan(&since); err != nil || since != "retired by a rotation at token_id 100" {
		t.Errorf("the retired index says %q, %v", since, err)
	}
	given := map[int]token.Token{}
	for i := 6000; i < 6020; i++ {
		given[i] = assign(t, pool, "pan_index", h2, dek, testPAN(i))
	}
	given[5000] = assign(t, pool, "pan_index", h2, dek, half) // asked for again, and answered

	if n, err := r.GivenSinceSwap(ctx); err != nil || n != 21 {
		t.Errorf("GivenSinceSwap = %d, %v, want 21", n, err)
	}
	if err := r.Rollback(ctx, 2*time.Second, nil); err == nil {
		t.Fatal("rolled back without the key the cards need")
	}
	if got, ok := tokenOf(t, pool, h2, testPAN(6000)); !ok || got != given[6000] {
		t.Fatal("a refused rollback changed the live index")
	}
	if err := r.Rollback(ctx, 2*time.Second, k1); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	for i, want := range given {
		if got, ok := tokenOf(t, pool, h1, testPAN(i)); !ok || got != want {
			t.Errorf("card %d was given %v after the swap and has %v (known: %v) after the rollback", i, want, got, ok)
		}
	}
	for i, p := range pans {
		if got, ok := tokenOf(t, pool, h1, p); !ok || got != tokens[i] {
			t.Fatalf("card %d had %v and has %v", i, tokens[i], got)
		}
	}
	var rows, distinct int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(DISTINCT token) FROM pan_index`).Scan(&rows, &distinct); err != nil {
		t.Fatal(err)
	}
	if rows != n+21 || distinct != rows {
		t.Errorf("%d rows with %d tokens, want %d of each", rows, distinct, n+21)
	}
	if got, _ := tokenOf(t, pool, h1, half); got == neverGiven {
		t.Error("the card has the token nobody was given")
	}
	// And the rotation can be finished after all, with every token as it is.
	mark, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Verify(ctx, 0); err == nil {
		t.Error("the gate passes before the new generation has the carried rows")
	}
	if _, err := r.Build(ctx, mark); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Verify(ctx, 121); err != nil {
		t.Errorf("a second build after a rollback: %v", err)
	}
	// The next card does not meet an id that is taken.
	assign(t, pool, "pan_index", h1, dek, testPAN(7000))
}

// A card that has its token in the first index alone when the swap comes, however late,
// would get another one from the second.
func TestSwapRefusesACardOnlyTheFirstIndexHas(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	k1, dek := loadKey(t, keys.PurposeIndex, 1, 0x20), loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()
	seed(t, pool, 50, k1, dek)
	r, k2 := newRotator(t, pool, "")
	defer k2.Destroy()
	h1, err := index.NewHasher(k1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, 50); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Verify(ctx, 50); err != nil {
		t.Fatal(err)
	}
	given := assign(t, pool, "pan_index", h1, dek, testPAN(900)) // after the gate
	if err := r.Swap(ctx, time.Second, 30*time.Second); !errors.Is(err, rotatesvc.ErrVerificationFailed) {
		t.Fatalf("Swap = %v, want ErrVerificationFailed", err)
	}
	if swapped, err := r.Swapped(ctx); err != nil || swapped {
		t.Fatalf("Swapped = %v, %v", swapped, err)
	}
	if got, ok := tokenOf(t, pool, h1, testPAN(900)); !ok || got != given {
		t.Error("the live index changed")
	}
}

// Two rows of the live index can be one card, from a release that let that happen.
func TestRollbackNamesACardThatIsThereTwice(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	k1, dek := loadKey(t, keys.PurposeIndex, 1, 0x20), loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()
	seed(t, pool, 10, k1, dek)
	r, k2 := newRotator(t, pool, "")
	defer k2.Destroy()
	h1, err := index.NewHasher(k1)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := index.NewHasher(k2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.Swap(ctx, time.Second, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	assign(t, pool, "pan_index", h2, dek, testPAN(900))
	assign(t, pool, "pan_index", h1, dek, testPAN(900)) // by a service on the old key
	err = r.Rollback(ctx, time.Second, k1)
	if !errors.Is(err, rotatesvc.ErrUniqueViolation) || !strings.Contains(err.Error(), "one card twice, with two tokens (token_id 11 and 12)") {
		t.Fatalf("Rollback = %v", err)
	}
	if swapped, err := r.Swapped(ctx); err != nil || !swapped {
		t.Errorf("Swapped = %v, %v after a refused rollback", swapped, err)
	}
}

// Two cards with each other's token have the ids, and the tokens, that they should.
func TestVerifyComparesWhichTokenARowHas(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	k1, dek := loadKey(t, keys.PurposeIndex, 1, 0x20), loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()
	seed(t, pool, 20, k1, dek)
	r, k2 := newRotator(t, pool, "")
	defer k2.Destroy()
	if _, err := r.Build(ctx, 20); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Verify(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE pan_index_v2 a SET token = b.token FROM pan_index_v2 b
		WHERE (a.token_id, b.token_id) IN ((3, 4), (4, 3))`); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Verify(ctx, 0); !errors.Is(err, rotatesvc.ErrVerificationFailed) {
		t.Errorf("Verify = %v, want ErrVerificationFailed", err)
	}
}

// A session with a write it has not ended, forgotten perhaps, makes Verify give up and
// name it. New cards do not wait behind Verify for longer than a moment.
func TestVerifyDoesNotHoldWritesUp(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	k1, dek := loadKey(t, keys.PurposeIndex, 1, 0x20), loadKey(t, keys.PurposeDEK, 1, 0x10)
	defer k1.Destroy()
	defer dek.Destroy()
	seed(t, pool, 10, k1, dek)
	r, k2 := newRotator(t, pool, "")
	defer k2.Destroy()
	h1, err := index.NewHasher(k1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, 10); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	k := h1.Sum(testPAN(800))
	if _, err := tx.Exec(ctx, `INSERT INTO pan_index (pan_hmac, token, batch_id) VALUES ($1, '\x0102030405060708', 9)`, k[:]); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := r.Verify(ctx, 0); done <- err }()
	var worst time.Duration
	for i := 900; ; i++ {
		start := time.Now()
		assign(t, pool, "pan_index", h1, dek, testPAN(i))
		worst = max(worst, time.Since(start))
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "the oldest is process") {
				t.Errorf("Verify = %v, want the session it waited for", err)
			}
			if worst > time.Second {
				t.Errorf("a card waited %v behind Verify", worst)
			}
			return
		case <-time.After(5 * time.Millisecond):
		}
	}
}
