package batch_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
)

// A service that a rotation's swap went past holds the old k_index. A row it
// wrote would be in the new index under a value nothing computes again, and the
// card would get another token.
func TestAssignRefusesAnIndexThatWasReplaced(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	s, err := pgstore.New(pool, pgstore.Config{Partitions: testPartitions})
	if err != nil {
		t.Fatal(err)
	}
	s = s.AllowUnreplicated()
	if err := s.PinIndex(ctx); err != nil {
		t.Fatal(err)
	}
	assign := func(b byte) ([]pgstore.Result, error) {
		tok, err := token.Generate()
		if err != nil {
			t.Fatal(err)
		}
		return s.Assign(ctx, 1, []pgstore.Assignment{{Key: index.Key{b}, Token: tok}})
	}
	first, err := assign(1)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := assign(1); err != nil || again[0].Token != first[0].Token || again[0].Assigned {
		t.Fatalf("a known key: %+v, %v", again, err)
	}
	if err := s.RequireDualWriteTable(ctx, "pan_index_v2"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("a dual write into nothing: err = %v", err)
	}
	for _, q := range []string{
		`CREATE TABLE pan_index_v2 (LIKE pan_index INCLUDING ALL)`,
		`ALTER TABLE pan_index RENAME TO pan_index_v1`,
		`ALTER TABLE pan_index_v2 RENAME TO pan_index`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := assign(2); !errors.Is(err, pgstore.ErrIndexReplaced) {
		t.Errorf("after the swap: err = %v, want ErrIndexReplaced", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pan_index`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows were written into the new index, %v", n, err)
	}
}
