package rotatesvc_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/rotatesvc"
	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
)

// A rotation given up before its swap leaves the live index as it is, and its k_index's
// number is not used again.
func TestAbandon(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	seed(t, pool, 50, loadKey(t, keys.PurposeIndex, 1, 0x30), loadKey(t, keys.PurposeDEK, 1, 0x10))
	r, _ := newRotator(t, pool, "")
	if _, err := r.Prove(ctx, "pan_index", 50, with(t, 0x30), one); err != nil {
		t.Fatal(err)
	}
	w, err := r.Watermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, w); err != nil {
		t.Fatal(err)
	}
	// Not while the next index has a token that the live one lacks.
	if _, err := pool.Exec(ctx, `INSERT INTO pan_index_v2 (pan_hmac, token, batch_id) VALUES ('\x000000000000000000000001', '\x0000000000000001', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := r.Abandon(ctx, time.Second); err == nil {
		t.Fatal("dropped an index with a token that is nowhere else")
	}
	if _, err := pool.Exec(ctx, `DELETE FROM pan_index_v2 WHERE batch_id = 1 AND pan_hmac = '\x000000000000000000000001'`); err != nil {
		t.Fatal(err)
	}
	if err := r.Abandon(ctx, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := r.Abandon(ctx, time.Second); !errors.Is(err, rotatesvc.ErrNothingNext) {
		t.Errorf("again: %v", err)
	}
	v, err := keyversions.Find(ctx, pool, keyversions.Index, 2)
	if err != nil || v == nil || !v.Retired {
		t.Fatalf("%+v, %v", v, err)
	}
	if v, err := keyversions.Find(ctx, pool, keyversions.Index, 1); err != nil || v == nil || v.Retired {
		t.Errorf("the live one: %+v, %v", v, err)
	}
	if needed, err := keyversions.Needed(ctx, pool, keyversions.Index, 2); err != nil || needed {
		t.Errorf("needed: %v, %v", needed, err)
	}
	if _, err := pool.Exec(ctx, "DROP TABLE vault_v2; "+pg.Schema(pg.Config{Partitions: partitions, Suffix: "_v2"})); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Build(ctx, w); !errors.Is(err, keyversions.ErrRetired) {
		t.Errorf("built with it again: %v", err)
	}
}

// The next index is under a new key: not the live one's, and not an older one's.
func TestBuildTakesANewKey(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	seed(t, pool, 20, loadKey(t, keys.PurposeIndex, 5, 0x30), loadKey(t, keys.PurposeDEK, 1, 0x10))
	r, _ := newRotator(t, pool, "")
	if _, err := r.Prove(ctx, "pan_index", 20, with(t, 0x30), func() int { return 5 }); err != nil {
		t.Fatal(err)
	}
	for version, fill := range map[int]byte{5: 0x30, 6: 0x30, 4: 0x44, 2: 0x22} {
		other, err := rotatesvc.New(rotatesvc.Config{Settled: settled, Partitions: partitions}, pool, mustKeyset(t), loadKey(t, keys.PurposeIndex, version, fill))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := other.Build(ctx, 20); !errors.Is(err, rotatesvc.ErrNotNext) {
			t.Errorf("v%d: %v", version, err)
		}
	}
}

// Nothing is changed while a failover could undo it.
func TestNoStepWithoutTheStandby(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	seed(t, pool, 20, loadKey(t, keys.PurposeIndex, 1, 0x30), loadKey(t, keys.PurposeDEK, 1, 0x10))
	lost := errors.New("no standby")
	gate := lost
	r, err := rotatesvc.New(rotatesvc.Config{Settled: func(context.Context) error { return gate }, Partitions: partitions, LockTimeout: 100 * time.Millisecond, RetryFor: time.Second},
		pool, mustKeyset(t), loadKey(t, keys.PurposeIndex, 2, 0x90))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Destroy()
	step := func(name string, f func() error) {
		t.Helper()
		gate = lost
		if err := f(); !errors.Is(err, lost) {
			t.Errorf("%s: %v", name, err)
		}
		gate = nil
		if err := f(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	step("prove", func() error { _, err := r.Prove(ctx, "pan_index", 20, with(t, 0x30), one); return err })
	step("build", func() error { _, err := r.Build(ctx, 20); return err })
	if _, err := r.Verify(ctx, 10); err != nil {
		t.Fatal(err)
	}
	step("swap", func() error { return r.Swap(ctx, 100*time.Millisecond, time.Millisecond) })
	step("rollback", func() error { return r.Rollback(ctx, time.Second, nil) })
	if _, err := r.Verify(ctx, 10); err != nil {
		t.Fatal(err)
	}
	step("swap", func() error { return r.Swap(ctx, 100*time.Millisecond, time.Millisecond) })
	step("drop-v1", func() error { return r.DropRetiredTable(ctx) })
}
