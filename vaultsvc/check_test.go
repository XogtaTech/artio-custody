package vaultsvc_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/vaultsvc"
	"github.com/xogtatech/artio-custody/vaultsvc/vaultstore"
)

// A KMS opens whatever was wrapped with it, so the rows are what say whether it
// was the right DEK.
func TestCheckDEKsFindsTheWrongDEK(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	v := newVault(t, pool, 1, 2)
	storeN(t, v, 20)
	checks, err := v.CheckDEKs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []vaultsvc.DEKCheck{{Version: 1, Rows: 5, Opened: 5, Sampled: true}, {Version: 2, Sampled: true, Newest: true, NewerRuledOut: true}}
	if len(checks) != 2 || checks[0] != want[0] || checks[1] != want[1] {
		t.Errorf("checks = %+v, want %+v", checks, want)
	}

	// The same version number, another key.
	store, err := vaultstore.New(pool, "vault")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := vaultsvc.NewKeyset(loadDEK(t, 1, 0x77))
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := vaultsvc.New(store, ks, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.CheckDEKs(ctx); err == nil || !strings.Contains(err.Error(), "DEK v1 opens none of 5") {
		t.Errorf("the wrong DEK: err = %v", err)
	}

	// A table that cannot be read in time is said to be unchecked.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `LOCK TABLE vault IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	checks, err = v.CheckDEKs(ctx)
	if err != nil || len(checks) != 2 || checks[0].Sampled || checks[1].Sampled {
		t.Errorf("checks = %+v, %v, want neither sampled", checks, err)
	}
}

func TestVaultIDSurvivesTheSchemaBeingAppliedAgain(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	id, err := vaultstore.VaultID(ctx, pool)
	if err != nil || len(id) != 36 {
		t.Fatalf("vault id %q, %v", id, err)
	}
	if _, err := pool.Exec(ctx, pg.KeyCustodySchema); err != nil {
		t.Fatal(err)
	}
	if again, err := vaultstore.VaultID(ctx, pool); err != nil || again != id {
		t.Errorf("vault id %q became %q, %v", id, again, err)
	}
}

// Rows under a version above every DEK here: dek.2 was deleted, or never
// brought. Serving would seal new cards under the DEK it superseded.
func TestCheckDEKsRefusesAnOlderVersion(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	storeN(t, newVault(t, pool, 1), 5)
	storeN(t, newVaultCurrent(t, pool, 2, 1, 2), 5)
	if _, err := newVault(t, pool, 1, 2).CheckDEKs(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := newVault(t, pool, 1).CheckDEKs(ctx); err == nil || !strings.Contains(err.Error(), "above") {
		t.Errorf("err = %v, want a refusal of a DEK below the rows'", err)
	}
}
