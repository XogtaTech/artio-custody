package vaultstore

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/token"
)

// A DEK version the dek_version column cannot hold must be refused before any
// database work, not wrapped into a different version: a row recorded under
// the wrong version could never be opened again.
func TestDEKVersionOutsideColumnRangeIsRefused(t *testing.T) {
	s := &Store{table: "vault"} // no pool: the check must come first
	var tok token.Token
	tok[0] = 1
	ctx := context.Background()
	for _, v := range []int{0, -1, math.MaxInt32 + 1, math.MaxInt32 + 7} {
		rows := []Row{{Token: tok, CT: make([]byte, pg.PanCTLen), DEKVersion: v}}
		if err := s.Put(ctx, rows); !errors.Is(err, ErrDEKVersionRange) {
			t.Errorf("Put with DEK version %d: got %v, want ErrDEKVersionRange", v, err)
		}
		if err := s.Rewrite(ctx, rows); !errors.Is(err, ErrDEKVersionRange) {
			t.Errorf("Rewrite with DEK version %d: got %v, want ErrDEKVersionRange", v, err)
		}
	}
	err := s.ScanRange(ctx, nil, nil, math.MaxInt32+1, 10, func([]Row) error { return nil })
	if !errors.Is(err, ErrDEKVersionRange) {
		t.Errorf("ScanRange filtered on DEK version 2^31: got %v, want ErrDEKVersionRange", err)
	}
}

func TestDEKVersionInColumnRangeConverts(t *testing.T) {
	for _, v := range []int{1, 2, math.MaxInt32} {
		got, err := dekVersion32(v)
		if err != nil || int(got) != v {
			t.Errorf("dekVersion32(%d) = %d, %v", v, got, err)
		}
	}
}
