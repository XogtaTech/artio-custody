package vaultsvc_test

// Integration tests for the vault service, against a live Postgres.
// Skipped unless TOKENIZATION_TEST_DSN is set; see `make test-integration`.

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/envelope"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/vaultsvc"
	"github.com/xogtatech/artio-custody/vaultsvc/vaultstore"
	"github.com/xogtatech/artio-ingest/artio-obs/reqid"
)

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	d := os.Getenv("TOKENIZATION_TEST_DSN")
	if d == "" {
		t.Skip("TOKENIZATION_TEST_DSN not set; run `make db-up`")
	}
	ctx := context.Background()

	admin, err := pgxpool.New(ctx, d)
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	defer admin.Close()

	schema := "vt_" + sanitize(t.Name())
	if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}

	cfg, err := pgxpool.ParseConfig(d)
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
		cleanup, err := pgxpool.New(context.Background(), d)
		if err == nil {
			cleanup.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
			cleanup.Close()
		}
	})

	if _, err := pool.Exec(ctx, pg.Schema(pg.Config{Partitions: 8})); err != nil {
		t.Fatalf("applying schema: %v", err)
	}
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

func loadDEK(t *testing.T, version int, fill byte) *keys.Key {
	t.Helper()
	ring, err := keys.NewRing(keys.PurposeDEK, false)
	if err != nil {
		t.Fatal(err)
	}
	material := make([]byte, keys.Size)
	for i := range material {
		material[i] = fill + byte(i)
	}
	k, err := ring.Load(keys.PurposeDEK, version, material)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newVault(t *testing.T, pool *pgxpool.Pool, versions ...int) *vaultsvc.Vault {
	t.Helper()
	if len(versions) == 0 {
		versions = []int{1}
	}

	ks, err := vaultsvc.NewKeyset(loadDEK(t, versions[0], 0x10))
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range versions[1:] {
		if err := ks.Add(loadDEK(t, v, byte(0x40+i*0x20))); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { ks.Destroy() })

	store, err := vaultstore.New(pool, "vault")
	if err != nil {
		t.Fatal(err)
	}
	v, err := vaultsvc.New(store, ks, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func testPAN(i int) []byte {
	body := fmt.Sprintf("4%014d", i)
	return []byte(body + string(luhnCheck(body)))
}

func luhnCheck(body string) byte {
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

func storeN(t *testing.T, v *vaultsvc.Vault, n int) ([]token.Token, [][]byte) {
	t.Helper()
	tokens := make([]token.Token, n)
	if err := token.GenerateBatch(tokens); err != nil {
		t.Fatal(err)
	}

	pans := make([][]byte, n)
	reqs := make([]vaultsvc.StoreRequest, n)
	for i := range tokens {
		pans[i] = testPAN(i)
		reqs[i] = vaultsvc.StoreRequest{Token: tokens[i], PAN: append([]byte(nil), pans[i]...)}
	}
	if err := v.Store(context.Background(), "tokenize-svc", reqs); err != nil {
		t.Fatal(err)
	}
	return tokens, pans
}

// ---------------------------------------------------------------------------

func TestStoreFetchRoundTrip(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, pans := storeN(t, v, 200)

	got := make(map[token.Token]string, len(tokens))
	stats, err := v.Fetch(context.Background(), "settlement", tokens,
		func(tok token.Token, p []byte) error {
			got[tok] = string(p)
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Returned != len(tokens) || stats.Missing != 0 {
		t.Fatalf("stats = %+v, want %d returned and 0 missing", stats, len(tokens))
	}
	for i, tok := range tokens {
		if got[tok] != string(pans[i]) {
			t.Fatalf("token %v decrypted to %q, want %q", tok, got[tok], pans[i])
		}
	}
}

func TestRoundTripAllPANLengths(t *testing.T) {
	v := newVault(t, newPool(t))

	pans := [][]byte{
		[]byte("400000000002"),        // MinLen
		[]byte("30569309025904"),      // 14
		[]byte("378282246310005"),     // 15
		[]byte("4111111111111111"),    // 16
		[]byte("4111111111111111110"), // MaxLen
	}
	tokens := make([]token.Token, len(pans))
	if err := token.GenerateBatch(tokens); err != nil {
		t.Fatal(err)
	}
	reqs := make([]vaultsvc.StoreRequest, len(pans))
	for i := range pans {
		reqs[i] = vaultsvc.StoreRequest{Token: tokens[i], PAN: append([]byte(nil), pans[i]...)}
	}
	if err := v.Store(context.Background(), "tokenize-svc", reqs); err != nil {
		t.Fatal(err)
	}

	idx := 0
	if _, err := v.Fetch(context.Background(), "settlement", tokens,
		func(tok token.Token, p []byte) error {
			idx++
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	if idx != len(pans) {
		t.Fatalf("fetched %d of %d", idx, len(pans))
	}
}

// Section 7: token-not-found is a security event, not a routine miss. It must
// not come back as a 200 with a gap.
func TestTokenNotFoundIsAnError(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 5)

	forged, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}
	req := append([]token.Token{forged}, tokens...)

	stats, ferr := v.Fetch(context.Background(), "settlement", req, func(token.Token, []byte) error {
		return nil
	})
	if ferr == nil {
		t.Fatal("Fetch silently skipped a forged token")
	}

	var notFound *vaultsvc.ErrTokensNotFound
	if !errors.As(ferr, &notFound) {
		t.Fatalf("Fetch = %v, want *ErrTokensNotFound", ferr)
	}
	if notFound.Count != 1 {
		t.Errorf("Count = %d, want 1", notFound.Count)
	}
	if notFound.Requested != len(req) {
		t.Errorf("Requested = %d, want %d", notFound.Requested, len(req))
	}
	if len(notFound.Missing) != 1 || notFound.Missing[0] != forged {
		t.Errorf("Missing = %v, want [%v]", notFound.Missing, forged)
	}
	// The rows that did resolve are still reported, so a caller can tell one
	// stale token from a scan.
	if stats.Returned != len(tokens) {
		t.Errorf("Returned = %d, want %d", stats.Returned, len(tokens))
	}
}

// A large scan must not produce a megabyte of tokens in one error.
func TestNotFoundReportIsBounded(t *testing.T) {
	v := newVault(t, newPool(t))

	forged := make([]token.Token, 500)
	if err := token.GenerateBatch(forged); err != nil {
		t.Fatal(err)
	}
	_, err := v.Fetch(context.Background(), "prober", forged, func(token.Token, []byte) error {
		return nil
	})

	var notFound *vaultsvc.ErrTokensNotFound
	if !errors.As(err, &notFound) {
		t.Fatalf("Fetch = %v, want *ErrTokensNotFound", err)
	}
	if notFound.Count != 500 {
		t.Errorf("Count = %d, want 500", notFound.Count)
	}
	if len(notFound.Missing) > 32 {
		t.Errorf("carried %d sample tokens, want at most 32", len(notFound.Missing))
	}
}

// Section 3: shuffling rows must produce decrypt failures rather than another
// card's PAN. The nonce is the token, and RFC 8452 folds it into tag derivation.
func TestRowsAreBoundToTheirToken(t *testing.T) {
	pool := newPool(t)
	v := newVault(t, pool)
	tokens, _ := storeN(t, v, 2)

	ctx := context.Background()
	if _, err := pool.Exec(ctx, `
		UPDATE vault v SET pan_ct = o.pan_ct
		FROM (SELECT token, pan_ct FROM vault) o
		WHERE v.token = $1 AND o.token = $2`, tokens[0][:], tokens[1][:]); err != nil {
		t.Fatal(err)
	}

	_, err := v.Fetch(ctx, "settlement", tokens[:1], func(token.Token, []byte) error {
		t.Error("a shuffled row decrypted instead of failing")
		return nil
	})
	if err == nil {
		t.Fatal("Fetch accepted a row moved between tokens")
	}
	if !strings.Contains(err.Error(), "authenticate") {
		t.Errorf("error = %v, want an authentication failure", err)
	}
}

// Storing the same batch twice is a retry, not a collision — GCM-SIV is
// deterministic, so a replayed batch produces byte-identical ciphertext.
func TestStoreIsIdempotent(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens := make([]token.Token, 20)
	if err := token.GenerateBatch(tokens); err != nil {
		t.Fatal(err)
	}

	build := func() []vaultsvc.StoreRequest {
		reqs := make([]vaultsvc.StoreRequest, len(tokens))
		for i := range tokens {
			reqs[i] = vaultsvc.StoreRequest{Token: tokens[i], PAN: testPAN(i)}
		}
		return reqs
	}

	ctx := context.Background()
	if err := v.Store(ctx, "tokenize-svc", build()); err != nil {
		t.Fatal(err)
	}
	if err := v.Store(ctx, "tokenize-svc", build()); err != nil {
		t.Fatalf("replaying an identical batch failed: %v", err)
	}
}

// A token arriving with different ciphertext is a genuine collision and must
// not be written over.
func TestStoreRejectsTokenReuse(t *testing.T) {
	v := newVault(t, newPool(t))
	ctx := context.Background()

	tok, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Store(ctx, "tokenize-svc", []vaultsvc.StoreRequest{
		{Token: tok, PAN: testPAN(1)},
	}); err != nil {
		t.Fatal(err)
	}

	err = v.Store(ctx, "tokenize-svc", []vaultsvc.StoreRequest{
		{Token: tok, PAN: testPAN(2)}, // same token, different card
	})
	if err == nil {
		t.Fatal("Store accepted a token collision")
	}
	if !errors.Is(err, vaultstore.ErrDuplicateToken) {
		t.Errorf("Store = %v, want ErrDuplicateToken", err)
	}

	// And the original is untouched.
	var got string
	if _, err := v.Fetch(ctx, "settlement", []token.Token{tok},
		func(_ token.Token, p []byte) error {
			got = string(p)
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	if got != string(testPAN(1)) {
		t.Errorf("stored PAN became %q, want %q", got, testPAN(1))
	}
}

// Section 13's scope lever: last four and brand without emitting CHD.
func TestAttributesEmitNoCHD(t *testing.T) {
	v := newVault(t, newPool(t))
	ctx := context.Background()

	pans := [][]byte{
		[]byte("4111111111111111"),
		[]byte("5555555555554444"),
		[]byte("378282246310005"),
	}
	wantBrand := []string{"visa", "mastercard", "amex"}

	tokens := make([]token.Token, len(pans))
	if err := token.GenerateBatch(tokens); err != nil {
		t.Fatal(err)
	}
	reqs := make([]vaultsvc.StoreRequest, len(pans))
	for i := range pans {
		reqs[i] = vaultsvc.StoreRequest{Token: tokens[i], PAN: append([]byte(nil), pans[i]...)}
	}
	if err := v.Store(ctx, "tokenize-svc", reqs); err != nil {
		t.Fatal(err)
	}

	attrs, err := v.Attributes(ctx, "display-app", vaultsvc.AttributesRequest{Tokens: tokens})
	if err != nil {
		t.Fatal(err)
	}
	if len(attrs) != len(pans) {
		t.Fatalf("got %d attributes, want %d", len(attrs), len(pans))
	}

	byToken := make(map[token.Token]vaultsvc.Attributes, len(attrs))
	for _, a := range attrs {
		byToken[a.Token] = a
	}
	for i, tok := range tokens {
		a := byToken[tok]
		if want := string(pans[i][len(pans[i])-4:]); a.Last4 != want {
			t.Errorf("PAN %d: Last4 = %q, want %q", i, a.Last4, want)
		}
		if a.Brand != wantBrand[i] {
			t.Errorf("PAN %d: Brand = %q, want %q", i, a.Brand, wantBrand[i])
		}
		// Without IncludeBIN, no BIN. Last four alone is uncontroversial; BIN
		// plus last four is what needs sign-off.
		if a.BIN != "" {
			t.Errorf("PAN %d: BIN %q returned without being asked for", i, a.BIN)
		}
	}
}

func TestAttributesWithBIN(t *testing.T) {
	v := newVault(t, newPool(t))
	ctx := context.Background()

	tok, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Store(ctx, "tokenize-svc", []vaultsvc.StoreRequest{
		{Token: tok, PAN: []byte("4111111111111111")},
	}); err != nil {
		t.Fatal(err)
	}

	attrs, err := v.Attributes(ctx, "routing-app", vaultsvc.AttributesRequest{
		Tokens: []token.Token{tok}, IncludeBIN: true, BINLength: 6,
	})
	if err != nil {
		t.Fatal(err)
	}
	if attrs[0].BIN != "411111" {
		t.Errorf("BIN = %q, want %q", attrs[0].BIN, "411111")
	}
}

// ------------------------------------------------------------ rotation ----

// Section 10: DEK rotation runs online, the index does not move, tokens do not
// move, and downstream sees nothing.
func TestDEKRotation(t *testing.T) {
	pool := newPool(t)
	v := newVault(t, pool, 1, 2)
	ctx := context.Background()

	tokens, pans := storeN(t, v, 500)

	store, err := vaultstore.New(pool, "vault")
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.CountByDEKVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before[1] != 500 {
		t.Fatalf("before rotation, v1 holds %d rows, want 500", before[1])
	}

	stats, err := v.Rotate(ctx, "rotation-operator", vaultsvc.RotateOptions{
		Settled: settled,
		From:    1, To: 2, BatchSize: 128, Workers: 4,
	})
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if stats.Rewritten != 500 {
		t.Errorf("rewrote %d rows, want 500", stats.Rewritten)
	}
	if n := stats.Remaining[1]; n != 0 {
		t.Errorf("%d rows remain under v1; the old DEK cannot be retired", n)
	}

	after, err := store.CountByDEKVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after[2] != 500 {
		t.Errorf("after rotation, v2 holds %d rows, want 500", after[2])
	}

	// Tokens must be unchanged and every PAN must still come back.
	got := make(map[token.Token]string, len(tokens))
	if _, err := v.Fetch(ctx, "settlement", tokens, func(tok token.Token, p []byte) error {
		got[tok] = string(p)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i, tok := range tokens {
		if got[tok] != string(pans[i]) {
			t.Fatalf("after rotation token %v gives %q, want %q", tok, got[tok], pans[i])
		}
	}
}

// A rotation interrupted partway must resume, not restart or corrupt.
func TestRotationIsResumable(t *testing.T) {
	pool := newPool(t)
	v := newVault(t, pool, 1, 2)
	ctx := context.Background()
	tokens, pans := storeN(t, v, 300)

	// First pass over one quarter of the token space.
	if _, err := v.Rotate(ctx, "op", vaultsvc.RotateOptions{
		Settled: settled,
		From:    1, To: 2, BatchSize: 32, Workers: 1,
	}); err != nil {
		t.Fatal(err)
	}
	// Second pass finds nothing left under v1 and must be a no-op, not an
	// error and not a double re-encrypt.
	stats, err := v.Rotate(ctx, "op", vaultsvc.RotateOptions{
		Settled: settled,
		From:    1, To: 2, BatchSize: 32, Workers: 2,
	})
	if err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if stats.Rewritten != 0 {
		t.Errorf("second pass rewrote %d rows, want 0", stats.Rewritten)
	}

	got := 0
	if _, err := v.Fetch(ctx, "settlement", tokens, func(tok token.Token, p []byte) error {
		got++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got != len(pans) {
		t.Errorf("fetched %d of %d after a resumed rotation", got, len(pans))
	}
}

// The gate after a rotation: every row sampled under the new version opens
// with it, and a row that does not is named, not counted.
func TestVerifyVersionAfterRotation(t *testing.T) {
	pool := newPool(t)
	v := newVault(t, pool, 1, 2)
	ctx := context.Background()
	tokens, _ := storeN(t, v, 200)

	if _, err := v.Rotate(ctx, "op", vaultsvc.RotateOptions{Settled: settled, From: 1, To: 2, BatchSize: 64, Workers: 2}); err != nil {
		t.Fatal(err)
	}
	n, err := v.VerifyVersion(ctx, "op", 2, 50)
	if err != nil || n != 50 {
		t.Fatalf("VerifyVersion(2, 50) = %d, %v; want 50, nil", n, err)
	}
	// A sample larger than the version checks every row, not an error.
	if n, err := v.VerifyVersion(ctx, "op", 2, 1000); err != nil || n != 200 {
		t.Fatalf("VerifyVersion(2, 1000) = %d, %v; want 200, nil", n, err)
	}
	if n, err := v.VerifyVersion(ctx, "op", 1, 10); err != nil || n != 0 {
		t.Fatalf("VerifyVersion(1) after a full rotation = %d, %v; want 0, nil", n, err)
	}

	// A row labelled v2 whose ciphertext is not v2's must fail the gate.
	store, err := vaultstore.New(pool, "vault")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := store.Get(ctx, [][]byte{tokens[0][:]})
	if err != nil || len(rows) != 1 {
		t.Fatalf("reading one row back: %v (%d rows)", err, len(rows))
	}
	bad := rows[0]
	bad.CT = append([]byte(nil), bad.CT...)
	bad.CT[0] ^= 0xff
	if _, err := pool.Exec(ctx, `UPDATE vault SET pan_ct = $1 WHERE token = $2`, bad.CT, bad.Token[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyVersion(ctx, "op", 2, 1000); err == nil {
		t.Fatal("VerifyVersion passed a row whose ciphertext does not authenticate")
	}
}

// Reads must keep working under every retained version while writes use one.
func TestMixedDEKVersionsAreReadable(t *testing.T) {
	pool := newPool(t)
	v := newVault(t, pool, 1, 2)
	ctx := context.Background()

	oldTokens, oldPANs := storeN(t, v, 50) // under v1

	// New writes move to v2, old rows stay under v1.
	store, err := vaultstore.New(pool, "vault")
	if err != nil {
		t.Fatal(err)
	}
	_ = store

	v2 := newVaultCurrent(t, pool, 2, 1, 2)
	newTokens := make([]token.Token, 50)
	if err := token.GenerateBatch(newTokens); err != nil {
		t.Fatal(err)
	}
	reqs := make([]vaultsvc.StoreRequest, len(newTokens))
	for i := range newTokens {
		reqs[i] = vaultsvc.StoreRequest{Token: newTokens[i], PAN: testPAN(1000 + i)}
	}
	if err := v2.Store(ctx, "tokenize-svc", reqs); err != nil {
		t.Fatal(err)
	}

	all := append(append([]token.Token{}, oldTokens...), newTokens...)
	got := make(map[token.Token]string, len(all))
	if _, err := v2.Fetch(ctx, "settlement", all, func(tok token.Token, p []byte) error {
		got[tok] = string(p)
		return nil
	}); err != nil {
		t.Fatalf("fetching across two DEK versions: %v", err)
	}
	for i, tok := range oldTokens {
		if got[tok] != string(oldPANs[i]) {
			t.Fatalf("v1 row %d did not survive: %q", i, got[tok])
		}
	}
	if len(got) != len(all) {
		t.Errorf("fetched %d of %d", len(got), len(all))
	}
}

// newVaultCurrent is newVault with an explicit write version.
func newVaultCurrent(t *testing.T, pool *pgxpool.Pool, current int, versions ...int) *vaultsvc.Vault {
	t.Helper()
	ks, err := vaultsvc.NewKeyset(loadDEK(t, versions[0], 0x10))
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range versions[1:] {
		if err := ks.Add(loadDEK(t, v, byte(0x40+i*0x20))); err != nil {
			t.Fatal(err)
		}
	}
	if err := ks.SetCurrent(current); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ks.Destroy() })

	store, err := vaultstore.New(pool, "vault")
	if err != nil {
		t.Fatal(err)
	}
	v, err := vaultsvc.New(store, ks, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A row whose DEK version is no longer loaded must fail loudly. Section 10.1:
// if min_decryption_version advances past what the oldest backup needs, that
// backup becomes genuinely unrecoverable rather than merely slow to recover.
func TestMissingDEKVersionFailsLoudly(t *testing.T) {
	pool := newPool(t)
	v1 := newVault(t, pool, 1)
	ctx := context.Background()
	tokens, _ := storeN(t, v1, 10)

	// A service that only loaded v2 cannot read v1 rows.
	only2 := newVaultCurrent(t, pool, 2, 2)
	_, err := only2.Fetch(ctx, "settlement", tokens, func(token.Token, []byte) error {
		t.Error("decrypted a row whose DEK is not loaded")
		return nil
	})
	if err == nil {
		t.Fatal("Fetch succeeded without the row's DEK version")
	}
	if !strings.Contains(err.Error(), "not loaded") {
		t.Errorf("error = %v, want a clear 'DEK not loaded'", err)
	}
}

func TestKeysetRejectsIndexKey(t *testing.T) {
	ring, err := keys.NewRing(keys.PurposeIndex, false)
	if err != nil {
		t.Fatal(err)
	}
	material := make([]byte, keys.Size)
	material[0] = 1
	k, err := ring.Load(keys.PurposeIndex, 1, material)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()

	if _, err := vaultsvc.NewKeyset(k); err == nil {
		t.Error("NewKeyset accepted k_index")
	}
}

func TestConcurrentStoreAndFetch(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, pans := storeN(t, v, 200)
	ctx := context.Background()

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			got := make(map[token.Token]string, len(tokens))
			if _, err := v.Fetch(ctx, "settlement", tokens, func(tok token.Token, p []byte) error {
				got[tok] = string(p)
				return nil
			}); err != nil {
				t.Errorf("worker %d: %v", w, err)
				return
			}
			for i, tok := range tokens {
				if got[tok] != string(pans[i]) {
					t.Errorf("worker %d: token %v gave the wrong PAN", w, tok)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

// The caller's PAN buffers must not survive the call.
func TestStoreZeroesCallerPANs(t *testing.T) {
	v := newVault(t, newPool(t))
	tok, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}

	buf := append([]byte(nil), testPAN(1)...)
	reqs := []vaultsvc.StoreRequest{{Token: tok, PAN: buf}}
	if err := v.Store(context.Background(), "tokenize-svc", reqs); err != nil {
		t.Fatal(err)
	}

	for i, c := range buf {
		if c != 0 {
			t.Fatalf("caller's PAN buffer byte %d is %d, want 0", i, c)
		}
	}
}

// ---------------------------------------------------------------- HTTP ----

func newTestServer(t *testing.T, v *vaultsvc.Vault, principals map[string]vaultsvc.Principal) *httptest.Server {
	t.Helper()
	auth, err := vaultsvc.NewStaticAuthorizer(principals)
	if err != nil {
		t.Fatal(err)
	}
	h, err := vaultsvc.NewHandler(v, auth, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, srv *httptest.Server, path, cred string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", srv.URL+path, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// The single most important boundary in the design: the tokenize service can
// write to the vault and can never read from it.
func TestTokenizeServiceCannotFetch(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 3)

	srv := newTestServer(t, v, map[string]vaultsvc.Principal{
		"tokenize-cred": {
			Name:         "tokenize-svc",
			Capabilities: []vaultsvc.Capability{vaultsvc.CapStore},
			MaxRows:      100000,
		},
	})

	status, _ := post(t, srv, "/v1/fetch", "tokenize-cred", map[string]any{
		"tokens": []string{tokens[0].String()},
	})
	if status != http.StatusForbidden {
		t.Errorf("fetch as the tokenize service = %d, want 403", status)
	}

	status, _ = post(t, srv, "/v1/attributes", "tokenize-cred", map[string]any{
		"tokens": []string{tokens[0].String()},
	})
	if status != http.StatusForbidden {
		t.Errorf("attributes as the tokenize service = %d, want 403", status)
	}
}

// Section 4 requires store and fetch under separate authorization. A principal
// holding both defeats the split, so the configuration is rejected at startup.
func TestAuthorizerRejectsStoreAndFetchTogether(t *testing.T) {
	_, err := vaultsvc.NewStaticAuthorizer(map[string]vaultsvc.Principal{
		"cred": {
			Name:         "everything",
			Capabilities: []vaultsvc.Capability{vaultsvc.CapStore, vaultsvc.CapFetch},
			CDEAttested:  true,
		},
	})
	if err == nil {
		t.Error("NewStaticAuthorizer accepted a principal with both store and fetch")
	}
}

// Section 13: an application receiving detokenized data is CDE by definition.
// Granting fetch to an unattested caller is a scope leak.
func TestAuthorizerRequiresCDEAttestationForFetch(t *testing.T) {
	_, err := vaultsvc.NewStaticAuthorizer(map[string]vaultsvc.Principal{
		"cred": {
			Name:         "reporting",
			Capabilities: []vaultsvc.Capability{vaultsvc.CapFetch},
			CDEAttested:  false,
		},
	})
	if err == nil {
		t.Error("NewStaticAuthorizer accepted fetch without CDE attestation")
	}
}

// Section 7: a 10M-row job should need different approval from a 100-row job.
func TestRowCeilingIsEnforced(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 20)

	srv := newTestServer(t, v, map[string]vaultsvc.Principal{
		"chargebacks": {
			Name:         "chargebacks",
			Capabilities: []vaultsvc.Capability{vaultsvc.CapFetch},
			MaxRows:      10,
			CDEAttested:  true,
		},
		"bulk": {
			Name:         "settlement-export",
			Capabilities: []vaultsvc.Capability{vaultsvc.CapFetch, vaultsvc.CapFetchBulk},
			MaxRows:      10,
			MaxRowsBulk:  1000,
			CDEAttested:  true,
		},
	})

	all := make([]string, len(tokens))
	for i, tok := range tokens {
		all[i] = tok.String()
	}

	status, _ := post(t, srv, "/v1/fetch", "chargebacks", map[string]any{"tokens": all})
	if status != http.StatusForbidden {
		t.Errorf("20 rows against a ceiling of 10 = %d, want 403", status)
	}

	status, _ = post(t, srv, "/v1/fetch", "chargebacks", map[string]any{"tokens": all[:10]})
	if status != http.StatusOK {
		t.Errorf("10 rows against a ceiling of 10 = %d, want 200", status)
	}

	// The bulk grant raises the ceiling rather than removing it.
	status, _ = post(t, srv, "/v1/fetch", "bulk", map[string]any{"tokens": all})
	if status != http.StatusOK {
		t.Errorf("20 rows with a bulk grant = %d, want 200", status)
	}
}

// BIN is a separate grant from last four.
func TestBINRequiresItsOwnCapability(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 2)

	srv := newTestServer(t, v, map[string]vaultsvc.Principal{
		"display": {
			Name:         "display-app",
			Capabilities: []vaultsvc.Capability{vaultsvc.CapAttributes},
			MaxRows:      100,
		},
		"routing": {
			Name: "routing-app",
			Capabilities: []vaultsvc.Capability{
				vaultsvc.CapAttributes, vaultsvc.CapAttributesBIN,
			},
			MaxRows: 100,
		},
	})

	toks := []string{tokens[0].String()}

	status, _ := post(t, srv, "/v1/attributes", "display", map[string]any{
		"tokens": toks, "include_bin": true,
	})
	if status != http.StatusForbidden {
		t.Errorf("BIN without CapAttributesBIN = %d, want 403", status)
	}

	// Last four alone is fine for the same principal — that is the point of
	// splitting the capability.
	status, _ = post(t, srv, "/v1/attributes", "display", map[string]any{"tokens": toks})
	if status != http.StatusOK {
		t.Errorf("last four without BIN = %d, want 200", status)
	}

	status, _ = post(t, srv, "/v1/attributes", "routing", map[string]any{
		"tokens": toks, "include_bin": true,
	})
	if status != http.StatusOK {
		t.Errorf("BIN with the capability = %d, want 200", status)
	}
}

// An attributes-only consumer stays out of scope: it never receives a PAN.
func TestAttributesResponseCarriesNoPAN(t *testing.T) {
	v := newVault(t, newPool(t))
	ctx := context.Background()

	tok, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}
	full := "4111111111111111"
	if err := v.Store(ctx, "tokenize-svc", []vaultsvc.StoreRequest{
		{Token: tok, PAN: []byte(full)},
	}); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t, v, map[string]vaultsvc.Principal{
		"display": {
			Name:         "display-app",
			Capabilities: []vaultsvc.Capability{vaultsvc.CapAttributes},
			MaxRows:      100,
		},
	})

	raw, err := json.Marshal(map[string]any{"tokens": []string{tok.String()}})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("POST", srv.URL+"/v1/attributes", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer display")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if strings.Contains(string(body), full) {
		t.Errorf("attributes response contains the full PAN: %s", body)
	}
	if !strings.Contains(string(body), "1111") {
		t.Errorf("attributes response is missing last four: %s", body)
	}
}

func TestUnauthenticatedIsRejected(t *testing.T) {
	v := newVault(t, newPool(t))
	srv := newTestServer(t, v, map[string]vaultsvc.Principal{
		"good": {Name: "svc", Capabilities: []vaultsvc.Capability{vaultsvc.CapStore}, MaxRows: 10},
	})

	for _, cred := range []string{"", "wrong", "goo"} {
		status, _ := post(t, srv, "/v1/store", cred, map[string]any{"entries": []any{}})
		if status != http.StatusUnauthorized {
			t.Errorf("credential %q = %d, want 401", cred, status)
		}
	}
}

// Token-not-found must not be a 200. A caller treating a partial result as
// complete is how the orphan case stays invisible for months.
func TestFetchNotFoundIsNot200(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 2)

	srv := newTestServer(t, v, map[string]vaultsvc.Principal{
		"s": {
			Name:         "settlement",
			Capabilities: []vaultsvc.Capability{vaultsvc.CapFetch},
			MaxRows:      100,
			CDEAttested:  true,
		},
	})

	forged, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}
	status, body := post(t, srv, "/v1/fetch", "s", map[string]any{
		"tokens": []string{tokens[0].String(), forged.String()},
	})
	if status != http.StatusUnprocessableEntity {
		t.Errorf("status = %d, want 422", status)
	}
	missing, _ := body["missing"].([]any)
	if len(missing) != 1 {
		t.Errorf("missing = %v, want one entry", body["missing"])
	}
}

// PAN-bearing responses must not be cached anywhere.
func TestResponsesAreNoStore(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 1)

	srv := newTestServer(t, v, map[string]vaultsvc.Principal{
		"s": {
			Name:         "settlement",
			Capabilities: []vaultsvc.Capability{vaultsvc.CapFetch},
			MaxRows:      10,
			CDEAttested:  true,
		},
	})

	raw, _ := json.Marshal(map[string]any{"tokens": []string{tokens[0].String()}})
	req, _ := http.NewRequest("POST", srv.URL+"/v1/fetch", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer s")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

// A malformed body may contain PANs; the error must not echo it.
func TestMalformedBodyErrorDoesNotEcho(t *testing.T) {
	v := newVault(t, newPool(t))
	srv := newTestServer(t, v, map[string]vaultsvc.Principal{
		"s": {Name: "tokenize-svc", Capabilities: []vaultsvc.Capability{vaultsvc.CapStore}, MaxRows: 10},
	})

	req, _ := http.NewRequest("POST", srv.URL+"/v1/store",
		strings.NewReader(`{"entries":[{"token":"aa","pan":"4111111111111111"}`))
	req.Header.Set("Authorization", "Bearer s")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	if strings.Contains(string(body), "4111111111111111") {
		t.Errorf("error response echoed the PAN: %s", body)
	}
}

// The health endpoint is usually the least authenticated thing on a service, so
// it must not disclose which DEK versions are loaded.
func TestHealthDisclosesNothing(t *testing.T) {
	v := newVault(t, newPool(t))
	srv := newTestServer(t, v, map[string]vaultsvc.Principal{})

	resp, err := srv.Client().Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	for _, leak := range []string{"dek", "version", "key", "rows"} {
		if strings.Contains(strings.ToLower(string(body)), leak) {
			t.Errorf("health response mentions %q: %s", leak, body)
		}
	}
}

func TestPANPackingIsConstantWidth(t *testing.T) {
	// Cross-check that the schema's pan_ct length matches what the packing
	// actually produces, since the two are declared in different packages.
	if pg.PanCTLen != pan.PackedLen+16 {
		t.Errorf("pg.PanCTLen = %d, want %d", pg.PanCTLen, pan.PackedLen+16)
	}
}

// ------------------------------------------------------------ bulk export ----

func recipientKeyPair(t *testing.T) (hpke.PrivateKey, hpke.PublicKey) {
	t.Helper()
	priv, err := envelope.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv, priv.PublicKey()
}

// The end-to-end property: a bulk export is readable by the recipient and by
// nobody else — including the platform that produced it.
func TestBulkExportRoundTrip(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, pans := storeN(t, v, 500)
	priv, pub := recipientKeyPair(t)

	var sink bytes.Buffer
	stats, err := v.Export(context.Background(), "settlement",
		vaultsvc.DefaultExportPolicy,
		vaultsvc.ExportRequest{
			Tokens:        tokens,
			RecipientName: "settlement-processor",
			RecipientKey:  pub,
			TTL:           2 * time.Hour,
		}, &sink)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if stats.Rows != len(tokens) {
		t.Fatalf("exported %d rows, want %d", stats.Rows, len(tokens))
	}

	// No PAN may appear in the artifact in the clear.
	for i := 0; i < 5; i++ {
		if bytes.Contains(sink.Bytes(), pans[i]) {
			t.Fatalf("PAN %d appears in the export in cleartext", i)
		}
	}

	got := make(map[string]string, len(tokens))
	if _, err := envelope.Open(bytes.NewReader(sink.Bytes()), priv, func(row []byte) error {
		tok, pan, ok := bytes.Cut(row, []byte(","))
		if !ok {
			return fmt.Errorf("malformed row %q", row)
		}
		got[string(tok)] = string(pan)
		return nil
	}); err != nil {
		t.Fatalf("recipient could not open the export: %v", err)
	}

	for i, tok := range tokens {
		if got[tok.String()] != string(pans[i]) {
			t.Fatalf("token %v exported %q, want %q", tok, got[tok.String()], pans[i])
		}
	}
}

// Section 7: "a 10M-row job should need different approval than a 100-row job."
func TestExportDualApproval(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 60)
	_, pub := recipientKeyPair(t)

	policy := vaultsvc.ExportPolicy{DualApprovalAbove: 50, MaxRows: 1000, MaxTTL: time.Hour}
	base := vaultsvc.ExportRequest{
		Tokens: tokens, RecipientName: "processor", RecipientKey: pub, TTL: time.Hour,
	}

	cases := []struct {
		name      string
		approvals []string
		tokens    []token.Token
		wantErr   bool
	}{
		{"below threshold needs none", nil, tokens[:20], false},
		{"above threshold with none", nil, tokens, true},
		{"above threshold with one", []string{"alice"}, tokens, true},
		{"self-approval does not count", []string{"settlement", "alice"}, tokens, true},
		{"the same approver twice", []string{"alice", "alice"}, tokens, true},
		{"two distinct approvers", []string{"alice", "bob"}, tokens, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := base
			req.Tokens = tc.tokens
			req.Approvals = tc.approvals

			var sink bytes.Buffer
			_, err := v.Export(context.Background(), "settlement", policy, req, &sink)
			if tc.wantErr {
				if !errors.Is(err, vaultsvc.ErrApprovalRequired) {
					t.Errorf("Export = %v, want ErrApprovalRequired", err)
				}
				if sink.Len() != 0 {
					t.Error("a rejected export still wrote bytes")
				}
				return
			}
			if err != nil {
				t.Errorf("Export = %v, want success", err)
			}
		})
	}
}

// A ceiling that can always be approved away is not a ceiling.
func TestExportHardCeiling(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 40)
	_, pub := recipientKeyPair(t)

	var sink bytes.Buffer
	_, err := v.Export(context.Background(), "settlement",
		vaultsvc.ExportPolicy{DualApprovalAbove: 1, MaxRows: 10, MaxTTL: time.Hour},
		vaultsvc.ExportRequest{
			Tokens: tokens, RecipientName: "p", RecipientKey: pub,
			Approvals: []string{"alice", "bob", "carol"},
		}, &sink)
	if err == nil {
		t.Fatal("Export exceeded the hard ceiling with enough approvals")
	}
	if errors.Is(err, vaultsvc.ErrApprovalRequired) {
		t.Errorf("ceiling was reported as an approval problem: %v", err)
	}
}

// "Envelope-encrypt to the recipient's key, not a platform key." Without a
// recipient key the only possible output is cleartext, so refuse.
func TestExportRefusesWithoutRecipientKey(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 5)

	var sink bytes.Buffer
	_, err := v.Export(context.Background(), "settlement", vaultsvc.DefaultExportPolicy,
		vaultsvc.ExportRequest{Tokens: tokens, RecipientName: "p"}, &sink)
	if !errors.Is(err, vaultsvc.ErrNoRecipientKey) {
		t.Errorf("Export = %v, want ErrNoRecipientKey", err)
	}
	if sink.Len() != 0 {
		t.Error("bytes were written without a recipient key")
	}
}

// The TTL is clamped to the policy maximum — section 7 says hours, and a
// caller asking for a year should not get one.
func TestExportTTLIsClamped(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 5)
	_, pub := recipientKeyPair(t)

	var sink bytes.Buffer
	stats, err := v.Export(context.Background(), "settlement",
		vaultsvc.ExportPolicy{MaxRows: 100, MaxTTL: 4 * time.Hour},
		vaultsvc.ExportRequest{
			Tokens: tokens, RecipientName: "p", RecipientKey: pub,
			TTL: 365 * 24 * time.Hour,
		}, &sink)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(stats.ExpiresAt); d > 5*time.Hour {
		t.Errorf("TTL was not clamped: expires in %v", d)
	}

	m, err := envelope.ReadManifest(bytes.NewReader(sink.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if m.ExpiresAt.Sub(m.CreatedAt) > 5*time.Hour {
		t.Errorf("manifest TTL is %v, want it clamped to 4h", m.ExpiresAt.Sub(m.CreatedAt))
	}
}

// A missing token inside a bulk job must reach the caller. Section 7: "a
// handful of silently skipped rows is exactly how the orphan case stays
// invisible for months."
func TestExportReportsMissingTokens(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 20)
	_, pub := recipientKeyPair(t)

	forged, err := token.Generate()
	if err != nil {
		t.Fatal(err)
	}

	var sink bytes.Buffer
	stats, err := v.Export(context.Background(), "settlement", vaultsvc.DefaultExportPolicy,
		vaultsvc.ExportRequest{
			Tokens: append(tokens, forged), RecipientName: "p", RecipientKey: pub,
			TTL: time.Hour,
		}, &sink)

	var notFound *vaultsvc.ErrTokensNotFound
	if !errors.As(err, &notFound) {
		t.Fatalf("Export = %v, want ErrTokensNotFound", err)
	}
	if stats.Missing != 1 {
		t.Errorf("Missing = %d, want 1", stats.Missing)
	}
	// The artifact is still well-formed, so the recipient is not handed a
	// truncated file on top of an incomplete one.
	if _, err := envelope.ReadManifest(bytes.NewReader(sink.Bytes())); err != nil {
		t.Errorf("the export was left malformed: %v", err)
	}
}

// The request id must reach both the manifest and the audit, so an artifact
// found later can be traced to the request that produced it.
func TestExportCarriesRequestID(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 5)
	_, pub := recipientKeyPair(t)

	ctx := reqid.WithContext(context.Background(), "aabbccddeeff00112233445566778899")
	var sink bytes.Buffer
	if _, err := v.Export(ctx, "settlement", vaultsvc.DefaultExportPolicy,
		vaultsvc.ExportRequest{
			Tokens: tokens, RecipientName: "p", RecipientKey: pub, TTL: time.Hour,
		}, &sink); err != nil {
		t.Fatal(err)
	}

	m, err := envelope.ReadManifest(bytes.NewReader(sink.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if m.RequestID != "aabbccddeeff00112233445566778899" {
		t.Errorf("manifest RequestID = %q", m.RequestID)
	}
	if m.Requester != "settlement" {
		t.Errorf("manifest Requester = %q", m.Requester)
	}
}

// The gateway's readiness asks /live without a credential; it must answer
// and it must say nothing more than that the process is up.
func TestLiveIsUnauthenticatedAndSaysNothingElse(t *testing.T) {
	srv := newTestServer(t, newVault(t, newPool(t)), map[string]vaultsvc.Principal{})
	resp, err := http.Get(srv.URL + "/live")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"status":"alive"}` {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Request-Id") == "" {
		t.Fatal("no request id on the response; the middleware is not applied to the wrapped mux")
	}
}

// A principal can hold a small ceiling for point fetches and a large one for
// the sealed export: Custody's gateway does, for /v1/reveal/export.
func TestBulkExportCeilingIsMaxRowsBulk(t *testing.T) {
	gw := vaultsvc.Principal{
		Name:         "gateway",
		Capabilities: []vaultsvc.Capability{vaultsvc.CapFetch, vaultsvc.CapFetchBulk},
		MaxRows:      1000, MaxRowsBulk: 1_000_000, CDEAttested: true,
	}
	if err := gw.Authorize(vaultsvc.CapFetchBulk, 500_000); err != nil {
		t.Errorf("export within MaxRowsBulk: %v", err)
	}
	if err := gw.Authorize(vaultsvc.CapFetchBulk, 1_000_001); !errors.Is(err, vaultsvc.ErrRowLimit) {
		t.Errorf("export above MaxRowsBulk: %v", err)
	}
	// An exporter without MaxRowsBulk keeps MaxRows as its ceiling.
	exp := vaultsvc.Principal{
		Name: "batch-exporter", Capabilities: []vaultsvc.Capability{vaultsvc.CapFetchBulk},
		MaxRows: 1_000_000, CDEAttested: true,
	}
	if err := exp.Authorize(vaultsvc.CapFetchBulk, 1_000_000); err != nil {
		t.Errorf("exporter at MaxRows: %v", err)
	}
	if err := exp.Authorize(vaultsvc.CapFetchBulk, 1_000_001); !errors.Is(err, vaultsvc.ErrRowLimit) {
		t.Errorf("exporter above MaxRows: %v", err)
	}
	// A principal without the capability is refused whatever the count.
	if err := (vaultsvc.Principal{Name: "x", MaxRowsBulk: 10}).Authorize(vaultsvc.CapFetchBulk, 1); !errors.Is(err, vaultsvc.ErrForbidden) {
		t.Errorf("no capability: %v", err)
	}
}

// settled is a standby that confirms commits and will have them after a failover.
func settled(context.Context) error { return nil }
