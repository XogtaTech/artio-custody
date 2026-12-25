package vaultsvc_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
	"github.com/xogtatech/artio-custody/vaultsvc"
	"github.com/xogtatech/artio-custody/vaultsvc/vaultstore"
)

func one(t *testing.T) []vaultsvc.StoreRequest {
	t.Helper()
	tok, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return []vaultsvc.StoreRequest{{Token: tok, PAN: []byte("4111111111111111")}}
}

// holding is a vault service with these DEKs, and the first one in use.
func holding(t *testing.T, pool *pgxpool.Pool, versions ...int) (*vaultsvc.Vault, *vaultsvc.Keyset) {
	t.Helper()
	ks, err := vaultsvc.NewKeyset(loadDEK(t, versions[0], byte(versions[0])))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range versions[1:] {
		if err := ks.Add(loadDEK(t, v, byte(v))); err != nil {
			t.Fatal(err)
		}
	}
	store, err := vaultstore.New(pool, "vault")
	if err != nil {
		t.Fatal(err)
	}
	v, err := vaultsvc.New(store, ks, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return v, ks
}

// A DEK whose removal has begun takes no card, from a service that was started before it
// and was told nothing; and a rotation back to it moves none.
func TestNoCardUnderARetiredDEK(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	was, _ := holding(t, pool, 1)
	if err := was.Store(ctx, "x", one(t)); err != nil {
		t.Fatal(err)
	}
	now, ks := holding(t, pool, 1, 2)
	if err := ks.SetCurrent(2); err != nil {
		t.Fatal(err)
	}
	if _, err := keyversions.Release(ctx, pool, keyversions.DEK, 1, settled, func(string) {}); err != nil {
		t.Fatalf("with a card under it: %v", err)
	}
	if err := was.Store(ctx, "x", one(t)); err != nil {
		t.Fatalf("it was not removed, and takes no card: %v", err)
	}
	if err := now.Store(ctx, "x", one(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := now.Rotate(ctx, "x", vaultsvc.RotateOptions{To: 2, Settled: settled}); err != nil {
		t.Fatal(err)
	}
	if err := was.MaySeal(ctx); err != nil {
		t.Error(err)
	}
	said := ""
	if free, err := keyversions.Release(ctx, pool, keyversions.DEK, 1, settled, func(s string) { said += s }); err != nil || !free {
		t.Fatalf("free %v, %v", free, err)
	}
	if !strings.Contains(said, "seal under dek.2 now") {
		t.Errorf("said %q", said)
	}
	if err := was.MaySeal(ctx); err == nil {
		t.Error("it refuses every card, and says it is ready")
	} else if strings.ContainsAny(err.Error(), "0123456789") {
		t.Errorf("/ready tells anyone the version: %v", err)
	}
	if err := now.MaySeal(ctx); err != nil {
		t.Error(err)
	}
	if err := was.Store(ctx, "x", one(t)); !errors.Is(err, keyversions.ErrRetired) {
		t.Errorf("stored under it: %v", err)
	}
	if _, err := now.Rotate(ctx, "x", vaultsvc.RotateOptions{To: 1, Settled: settled}); !errors.Is(err, keyversions.ErrRetired) {
		t.Errorf("moved to it: %v", err)
	}
	if needed, err := keyversions.Needed(ctx, pool, keyversions.DEK, 1); err != nil || needed {
		t.Errorf("a card is under it: %v, %v", needed, err)
	}
	// And the one that new cards are sealed under does not go, with no card yet or many.
	if _, err := pool.Exec(ctx, "TRUNCATE vault"); err != nil {
		t.Fatal(err)
	}
	if _, err := keyversions.Release(ctx, pool, keyversions.DEK, 2, settled, func(string) {}); !errors.Is(err, keyversions.ErrInUse) {
		t.Errorf("the one in use: %v", err)
	}
}

// A write that was under way when the removal began is waited for and seen.
func TestAWriteUnderWayIsSeen(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	v, ks := holding(t, pool, 1, 2)
	if err := v.Store(ctx, "x", one(t)); err != nil { // so that v1 is used
		t.Fatal(err)
	}
	if err := ks.SetCurrent(2); err != nil {
		t.Fatal(err)
	}
	if err := v.Store(ctx, "x", one(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM vault WHERE dek_version = 1"); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO vault (token, pan_ct, dek_version) SELECT '\x0101010101010101', pan_ct, 1 FROM vault LIMIT 1`); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		free bool
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		free, err := keyversions.Release(ctx, pool, keyversions.DEK, 1, settled, func(string) {})
		got <- answer{free, err}
	}()
	select {
	case a := <-got:
		t.Fatalf("did not wait: %+v", a)
	case <-time.After(700 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if a := <-got; a.err != nil || a.free {
		t.Errorf("%+v, and there is a card under it", a)
	}
	if v, err := keyversions.Find(ctx, pool, keyversions.DEK, 1); err != nil || v.Retired {
		t.Errorf("still marked: %+v, %v", v, err)
	}
}

// The standby is asked before the mark and before the answer.
func TestReleaseAsksTheStandbyTwice(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	v, ks := holding(t, pool, 1, 2)
	if err := ks.SetCurrent(2); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(v.RecordDEKs(ctx), v.Store(ctx, "x", one(t))); err != nil {
		t.Fatal(err)
	}
	lost := errors.New("no standby")
	for failAt := 1; failAt <= 2; failAt++ {
		asked := 0
		free, err := keyversions.Release(ctx, pool, keyversions.DEK, 1, func(context.Context) error {
			if asked++; asked == failAt {
				return lost
			}
			return nil
		}, func(string) {})
		if !errors.Is(err, lost) {
			t.Errorf("%d: free %v, %v", failAt, free, err)
		}
		if k, err := keyversions.Find(ctx, pool, keyversions.DEK, 1); err != nil || k.Retired != (failAt == 2) {
			t.Errorf("%d: %+v, %v", failAt, k, err)
		}
	}
}

// One number is one key's, whoever comes first, and a standby writes nothing.
func TestANumberIsOneKeys(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	check, other := make([]byte, 16), append(make([]byte, 15), 1)
	if err := keyversions.Record(ctx, pool, keyversions.DEK, 3, check, false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := keyversions.Record(ctx, pool, keyversions.DEK, 3, check, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := keyversions.Record(ctx, pool, keyversions.DEK, 3, other, true); !errors.Is(err, keyversions.ErrOtherKey) {
		t.Errorf("another key: %v", err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SET default_transaction_read_only = on"); err != nil {
		t.Fatal(err)
	}
	if err := keyversions.Record(ctx, conn, keyversions.DEK, 4, check, true); err != nil {
		t.Errorf("a version a standby does not have yet: %v", err)
	}
	if err := keyversions.Record(ctx, conn, keyversions.DEK, 3, other, true); !errors.Is(err, keyversions.ErrOtherKey) {
		t.Errorf("another key, on a standby: %v", err)
	}
	if _, err := conn.Exec(ctx, "RESET default_transaction_read_only"); err != nil {
		t.Fatal(err)
	}
	if n, err := keyversions.Highest(ctx, pool, keyversions.DEK); err != nil || n != 3 {
		t.Errorf("%d, %v", n, err)
	}
}

// Which DEKs a service has to hold, and which it uses by itself.
func TestWhichDEKs(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	v, _ := holding(t, pool, 1)
	if err := v.Store(ctx, "x", one(t)); err != nil {
		t.Fatal(err)
	}
	both, ks := holding(t, pool, 1, 2)
	if err := ks.SetCurrent(2); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(both.RecordDEKs(ctx), both.UseNewestUsed(ctx)); err != nil || ks.Current() != 1 {
		t.Errorf("v%d, and v2 was only added: %v", ks.Current(), err)
	}
	if err := ks.SetCurrent(2); err != nil {
		t.Fatal(err)
	}
	if err := both.Store(ctx, "x", one(t)); err != nil {
		t.Fatal(err)
	}
	if err := both.UseNewestUsed(ctx); err != nil || ks.Current() != 2 {
		t.Errorf("v%d: %v", ks.Current(), err)
	}
	// An older copy of the keys lacks v2, with cards and, with none, by the record alone.
	if err := v.MissingDEKs(ctx, true); !errors.Is(err, vaultsvc.ErrMissingDEK) {
		t.Error(err)
	}
	if err := v.MissingDEKs(ctx, false); !errors.Is(err, vaultsvc.ErrMissingDEK) {
		t.Error(err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE vault"); err != nil {
		t.Fatal(err)
	}
	if err := v.MissingDEKs(ctx, true); !errors.Is(err, vaultsvc.ErrMissingDEK) {
		t.Error(err)
	}
	if err := v.MissingDEKs(ctx, false); err != nil {
		t.Error(err)
	}
}
