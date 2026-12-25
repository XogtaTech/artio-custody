package rotatesvc_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/rotatesvc"
	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
)

// with is a Hash under a key that is somewhere else.
func with(t *testing.T, fill byte) rotatesvc.Hash {
	h, err := index.NewHasher(loadKey(t, keys.PurposeIndex, 1, fill))
	if err != nil {
		t.Fatal(err)
	}
	return func(pans [][]byte) ([]index.Key, error) {
		out := make([]index.Key, len(pans))
		return out, h.SumBatch(out, pans)
	}
}

// A database with cards and no check gets one from the key that its cards are under, and
// from no other; and an index of two keys gets none.
func TestProve(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	k1, dek := loadKey(t, keys.PurposeIndex, 1, 0x30), loadKey(t, keys.PurposeDEK, 1, 0x10)
	seed(t, pool, 700, k1, dek)
	r, _ := newRotator(t, pool, "")
	recorded := func() (n int) {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM index_key_check WHERE generation = 'pan_index'::regclass::oid`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := r.Prove(ctx, "pan_index", 500, with(t, 0x31), one); !errors.Is(err, rotatesvc.ErrOtherIndexKey) || recorded() != 0 {
		t.Fatalf("another key: %v, %d recorded", err, recorded())
	}
	p, err := r.Prove(ctx, "pan_index", 500, with(t, 0x30), one)
	if err != nil || recorded() != 1 || p.Cards < 400 || p.Same != p.Cards {
		t.Fatalf("%+v, %v, %d recorded", p, err, recorded())
	}
	// A wrong check that is there already gives way to a proof, and to nothing less.
	if _, err := pool.Exec(ctx, `UPDATE index_key_check SET check_hmac = '\x000000000000000000000000'`); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Prove(ctx, "pan_index", 500, with(t, 0x31), one); err == nil {
		t.Error("another key was proved")
	}
	if _, err := r.Prove(ctx, "pan_index", 500, with(t, 0x30), one); err != nil {
		t.Error(err)
	}
	// One card that a service on another key took last: both keys are refused.
	h := with(t, 0x31)
	k, err := h([][]byte{testPAN(3)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pan_index (pan_hmac, token, batch_id) SELECT $1, token, 2 FROM pan_index ORDER BY token_id LIMIT 1`, k[0][:]); err != nil {
		t.Fatal(err)
	}
	for _, fill := range []byte{0x30, 0x31} {
		if p, err := r.Prove(ctx, "pan_index", 500, with(t, fill), one); !errors.Is(err, rotatesvc.ErrOtherIndexKey) {
			t.Errorf("an index of two keys: %+v, %v", p, err)
		}
	}
	if _, err := r.Prove(ctx, "vault", 5, with(t, 0x30), one); err == nil {
		t.Error("proved a table that is no index")
	}
}

// Of an empty index any key is the right one, and it is recorded.
func TestProveAnEmptyIndex(t *testing.T) {
	r, _ := newRotator(t, newPool(t), "")
	if p, err := r.Prove(context.Background(), "pan_index", 10, with(t, 1), one); err != nil || p.Cards != 0 {
		t.Errorf("%+v, %v", p, err)
	}
}

// A next index with rows and no check is not certified for whichever key build is given.
func TestBuildProvesWhatIsThere(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	seed(t, pool, 50, loadKey(t, keys.PurposeIndex, 1, 0x30), loadKey(t, keys.PurposeDEK, 1, 0x10))
	r, _ := newRotator(t, pool, "")
	w, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, w); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE index_key_check"); err != nil { // as a restore leaves it
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, w); err != nil {
		t.Errorf("the same key, again: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE index_key_check"); err != nil {
		t.Fatal(err)
	}
	other, err := rotatesvc.New(rotatesvc.Config{Settled: settled, Partitions: partitions}, pool, mustKeyset(t), loadKey(t, keys.PurposeIndex, 2, 0x91))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Build(ctx, w); !errors.Is(err, keyversions.ErrOtherKey) {
		t.Errorf("another key of this number: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE key_version"); err != nil { // a database from before it
		t.Fatal(err)
	}
	if _, err := other.Build(ctx, w); !errors.Is(err, rotatesvc.ErrOtherIndexKey) {
		t.Errorf("another key: %v", err)
	}
}

// The check of a dropped index does not stay for a table that gets its oid.
func TestDropTakesTheCheckAlong(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	r, _ := newRotator(t, pool, "")
	if _, err := pool.Exec(ctx, "ALTER TABLE pan_index RENAME TO pan_index_v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Prove(ctx, "pan_index_v1", 10, with(t, 1), one); err != nil {
		t.Fatal(err)
	}
	if err := r.DropRetiredTable(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM index_key_check").Scan(&n); err != nil || n != 0 {
		t.Error(fmt.Sprint(n, " checks left, ", err))
	}
}

// A service that ran on another key for a while left its rows next to each other, neither
// among the newest nor all over the index. A run of more than one in 512 of them is met;
// one row need not be, and with every card compared it is.
func TestProveMeetsARun(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	k1, dek := loadKey(t, keys.PurposeIndex, 1, 0x30), loadKey(t, keys.PurposeDEK, 1, 0x10)
	const cards = 3000
	seed(t, pool, cards, k1, dek)
	r, _ := newRotator(t, pool, "")
	other, right := with(t, 0x31), with(t, 0x30)
	var first int64
	if err := pool.QueryRow(ctx, "SELECT min(token_id) FROM pan_index").Scan(&first); err != nil {
		t.Fatal(err)
	}
	// Under the other key: a card, by its place among the rows.
	move := func(from, n int) {
		t.Helper()
		for i := from; i < from+n; i++ {
			k, err := other([][]byte{testPAN(i)})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, "UPDATE pan_index SET pan_hmac = $1 WHERE token_id = $2", k[0][:], first+int64(i)); err != nil {
				t.Fatal(err)
			}
		}
	}
	all := func() (p rotatesvc.Proof, found []rotatesvc.Misplaced, err error) {
		p, err = r.ProveAll(ctx, "pan_index", right, one, func(m rotatesvc.Misplaced) error { found = append(found, m); return nil })
		return p, found, err
	}
	if p, found, err := all(); err != nil || p.Cards != cards || p.Same != cards || len(found) != 0 {
		t.Fatalf("%+v, %d misplaced, %v", p, len(found), err)
	}

	move(1201, cards/rotatesvc.AlongIDs+2)
	// With no luck from the other two samples: each is one card.
	if p, err := r.Prove(ctx, "pan_index", 1, right, one); !errors.Is(err, rotatesvc.ErrOtherIndexKey) {
		t.Errorf("a run was not met: %+v, %v", p, err)
	}
	// One of these cards came again under the right key: it has two tokens.
	h, err := index.NewHasher(k1)
	if err != nil {
		t.Fatal(err)
	}
	again := assign(t, pool, "pan_index", h, dek, testPAN(1202))
	p, found, err := all()
	if !errors.Is(err, rotatesvc.ErrOtherIndexKey) || p.Cards != cards+1 || len(found) != cards/rotatesvc.AlongIDs+2 {
		t.Fatalf("%+v, %d misplaced, %v", p, len(found), err)
	}
	for i, m := range found {
		if m.Row.ID != first+1201+int64(i) || (m.Other.ID != 0) != (i == 1) || (i == 1 && m.Other.Token != again) {
			t.Errorf("%d: %+v", i, m)
		}
	}
}

// one is the number of the key of with.
func one() int { return 1 }
