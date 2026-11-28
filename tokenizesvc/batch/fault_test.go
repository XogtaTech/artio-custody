//go:build faultinject

package batch_test

// Fault injection at the transaction boundaries where a crash could leave state
// the platform cannot recover from.
//
// Run with:
//
//	make test-faults
//
// These only compile with -tags faultinject, and the injection machinery only
// exists in a binary built that way. A production binary has no fault points at
// all — not disabled ones. See core/fault/names.go.
//
// # What is actually being tested
//
// Section 9 names one failure as unrecoverable:
//
//	This is not recoverable by backfill — the mapping never existed anywhere
//	else.
//
// That is the orphan: a token in a caller's hands whose PAN was never stored.
// The ordering in the assignment path is supposed to make it unreachable — the
// vault is written before pan_index, so a crash in between wastes a token
// rather than orphaning one. "Supposed to" is what these tests are for.

import (
	"context"
	"errors"
	"testing"

	"github.com/xogtatech/artio-custody/core/fault"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
)

var errInjected = errors.New("injected failure")

// countRows returns (pan_index rows, vault rows).
func countRows(t *testing.T, h *harness) (int, int) {
	t.Helper()
	ctx := context.Background()
	var idx, vault int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM pan_index`).Scan(&idx); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM vault`).Scan(&vault); err != nil {
		t.Fatal(err)
	}
	return idx, vault
}

// orphans counts pan_index rows whose token has no vault row. This must be zero
// at every instant, whatever failed.
func orphans(t *testing.T, h *harness) int {
	t.Helper()
	var n int
	if err := h.pool.QueryRow(context.Background(), `
		SELECT count(*) FROM pan_index p
		WHERE NOT EXISTS (SELECT 1 FROM vault v WHERE v.token = p.token)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The orphan is the one failure section 9 calls unrecoverable. Killing the
// process between the vault write and the pan_index insert must not produce
// one.
func TestCrashBetweenVaultAndIndexCreatesNoOrphan(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(50)

	defer fault.Reset()
	fault.Arm(fault.AfterVaultStore, errInjected, 0)

	if _, err := h.tok.Tokenize(ctx, 1, pans); err == nil {
		t.Fatal("Tokenize succeeded despite an injected failure")
	}
	if fault.Fired(fault.AfterVaultStore) == 0 {
		t.Fatal("the fault point never fired; the code path has moved and this test asserts nothing")
	}
	fault.Reset()

	idx, vault := countRows(t, h)
	if n := orphans(t, h); n != 0 {
		t.Fatalf("%d orphaned mappings — tokens that can never be detokenized", n)
	}
	// Vault rows without index entries are the acceptable side of the trade:
	// wasted tokens that nothing references.
	if idx != 0 {
		t.Errorf("pan_index holds %d rows after a failure before the insert", idx)
	}
	t.Logf("after the crash: %d index rows, %d vault rows, 0 orphans", idx, vault)

	// And the retry completes, giving every PAN a token.
	res, err := h.tok.Tokenize(ctx, 2, pans)
	if err != nil {
		t.Fatalf("retry after the crash: %v", err)
	}
	for i, tok := range res.Tokens {
		if tok.IsZero() {
			t.Fatalf("PAN %d has no token after the retry", i)
		}
	}
	if n := orphans(t, h); n != 0 {
		t.Fatalf("%d orphans after the retry", n)
	}
}

// Section 11: "a partial batch is not a corruption, it is a resumable one."
// Some partitions commit, the rest do not, and the retry must produce the same
// tokens for the committed ones rather than a second set.
func TestPartialBatchIsResumable(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(200)

	defer fault.Reset()
	// Let two partitions through, then fail. testPartitions is 8, so most of
	// the batch is left undone.
	fault.Arm(fault.MidPartitions, errInjected, 2)

	if _, err := h.tok.Tokenize(ctx, 1, pans); err == nil {
		t.Fatal("Tokenize succeeded despite an injected mid-batch failure")
	}
	if fault.Fired(fault.MidPartitions) == 0 {
		t.Fatal("the fault point never fired")
	}
	fault.Reset()

	committed, _ := countRows(t, h)
	if committed == 0 {
		t.Skip("no partition committed before the failure; nothing partial to resume")
	}
	if committed == len(pans) {
		t.Skip("the whole batch committed; nothing partial to resume")
	}
	t.Logf("%d of %d mappings committed before the failure", committed, len(pans))

	// Capture what survived, so the retry can be checked against it.
	before := map[index.Key]token.Token{}
	rows, err := h.pool.Query(ctx, `SELECT pan_hmac, token FROM pan_index`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k, tk []byte
		if err := rows.Scan(&k, &tk); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		var key index.Key
		var tok token.Token
		copy(key[:], k)
		copy(tok[:], tk)
		before[key] = tok
	}
	rows.Close()

	// The retry.
	res, err := h.tok.Tokenize(ctx, 2, pans)
	if err != nil {
		t.Fatalf("retry after a partial batch: %v", err)
	}

	// Every mapping that had committed must come back with the same token.
	hasher := newHasherClient(t)
	keys := make([]index.Key, len(pans))
	if err := hasher.SumBatch(keys, pans); err != nil {
		t.Fatal(err)
	}
	same := 0
	for i, k := range keys {
		if want, ok := before[k]; ok {
			if res.Tokens[i] != want {
				t.Fatalf("PAN %d had token %v before the crash and %v after the retry — "+
					"the same card got two tokens", i, want, res.Tokens[i])
			}
			same++
		}
	}
	t.Logf("%d pre-existing mappings all returned their original tokens", same)

	final, _ := countRows(t, h)
	if final != len(pans) {
		t.Errorf("after the retry pan_index holds %d rows for %d PANs", final, len(pans))
	}
	if n := orphans(t, h); n != 0 {
		t.Fatalf("%d orphans after the retry", n)
	}
}

// Section 9's ordering rule, at the exact instant it protects: everything is
// committed and replicated, and the process dies before the caller is told.
// Nothing was released, so the retry must be indistinguishable from a first
// attempt that happened to be slow.
func TestCrashBeforeEmitReleasesNothing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(80)

	defer fault.Reset()
	fault.Arm(fault.BeforeEmit, errInjected, 0)

	res, err := h.tok.Tokenize(ctx, 1, pans)
	if err == nil {
		t.Fatal("Tokenize returned tokens despite failing before emit")
	}
	if res != nil && len(res.Tokens) > 0 {
		t.Fatalf("%d tokens were released despite the failure", len(res.Tokens))
	}
	if fault.Fired(fault.BeforeEmit) == 0 {
		t.Fatal("the fault point never fired")
	}
	fault.Reset()

	// The mappings are durable — they were committed before the failure.
	committed, _ := countRows(t, h)
	if committed != len(pans) {
		t.Fatalf("pan_index holds %d rows, want %d: the commits should have completed",
			committed, len(pans))
	}
	if n := orphans(t, h); n != 0 {
		t.Fatalf("%d orphans", n)
	}

	// The retry finds them all and emits the same tokens it would have.
	retry, err := h.tok.Tokenize(ctx, 2, pans)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if retry.Stats.Assigned != 0 {
		t.Errorf("retry assigned %d new tokens; every mapping already existed",
			retry.Stats.Assigned)
	}
	after, _ := countRows(t, h)
	if after != len(pans) {
		t.Errorf("retry created rows: %d, want %d", after, len(pans))
	}
}

// A crash after the commits but before the delta is published leaves this
// process with durable mappings it has not indexed. The next batch must still
// find them — from Postgres, via the re-select — rather than assigning again.
func TestCrashBeforeDeltaPublishDoesNotDuplicate(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(60)

	defer fault.Reset()
	fault.Arm(fault.AfterAssign, errInjected, 0)

	if _, err := h.tok.Tokenize(ctx, 1, pans); err == nil {
		t.Fatal("Tokenize succeeded despite an injected failure")
	}
	if fault.Fired(fault.AfterAssign) == 0 {
		t.Fatal("the fault point never fired")
	}
	fault.Reset()

	committed, _ := countRows(t, h)
	if committed != len(pans) {
		t.Fatalf("pan_index holds %d rows, want %d", committed, len(pans))
	}
	// The delta never saw them, which is the condition being tested.
	if h.shard.Delta().Len() != 0 {
		t.Fatalf("the delta holds %d mappings; the failure should have preceded the merge",
			h.shard.Delta().Len())
	}

	// A second batch must resolve them from Postgres, not mint new tokens.
	res, err := h.tok.Tokenize(ctx, 2, pans)
	if err != nil {
		t.Fatalf("second batch: %v", err)
	}
	if res.Stats.Assigned != 0 {
		t.Errorf("second batch assigned %d tokens for PANs already in Postgres — "+
			"an unpublished delta caused re-tokenization", res.Stats.Assigned)
	}
	if res.Stats.ResolvedDB != len(pans) {
		t.Errorf("second batch resolved %d from the database, want %d",
			res.Stats.ResolvedDB, len(pans))
	}
	after, _ := countRows(t, h)
	if after != len(pans) {
		t.Errorf("pan_index grew to %d rows for %d PANs", after, len(pans))
	}
}

// Failing between sealing a PAN and storing it must leave nothing at all: no
// vault row, and therefore no index row either.
func TestCrashInVaultStoreLeavesNothing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(30)

	defer fault.Reset()
	fault.Arm(fault.VaultAfterSeal, errInjected, 0)

	if _, err := h.tok.Tokenize(ctx, 1, pans); err == nil {
		t.Fatal("Tokenize succeeded despite the vault failing")
	}
	fault.Reset()

	idx, vault := countRows(t, h)
	if idx != 0 || vault != 0 {
		t.Errorf("after a failure inside the vault store: %d index rows, %d vault rows, want 0 and 0",
			idx, vault)
	}

	res, err := h.tok.Tokenize(ctx, 2, pans)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if res.Stats.Assigned != len(pans) {
		t.Errorf("retry assigned %d, want %d", res.Stats.Assigned, len(pans))
	}
	if n := orphans(t, h); n != 0 {
		t.Fatalf("%d orphans after the retry", n)
	}
}

// Repeated failures at the same point must not accumulate state. A batch
// retried five times through a crash must still produce exactly one mapping per
// PAN.
func TestRepeatedCrashesDoNotAccumulate(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(40)

	defer fault.Reset()
	for i := 0; i < 5; i++ {
		fault.Arm(fault.BeforeEmit, errInjected, 0)
		if _, err := h.tok.Tokenize(ctx, int64(i+1), pans); err == nil {
			t.Fatalf("attempt %d succeeded despite the injected failure", i)
		}
		fault.Reset()

		idx, _ := countRows(t, h)
		if idx != len(pans) {
			t.Fatalf("after attempt %d: %d rows for %d PANs", i, idx, len(pans))
		}
		if n := orphans(t, h); n != 0 {
			t.Fatalf("after attempt %d: %d orphans", i, n)
		}
	}

	res, err := h.tok.Tokenize(ctx, 99, pans)
	if err != nil {
		t.Fatalf("final attempt: %v", err)
	}
	if res.Stats.Assigned != 0 {
		t.Errorf("final attempt assigned %d tokens after five crashes", res.Stats.Assigned)
	}
	idx, _ := countRows(t, h)
	if idx != len(pans) {
		t.Errorf("five crashes left %d rows for %d PANs", idx, len(pans))
	}
}

// The machinery itself must be inert without the tag. This test only compiles
// with it, so its job is to assert the opposite of what the no-op build does —
// if Enabled were ever false here, every test above would be passing vacuously.
func TestInjectionIsCompiledIn(t *testing.T) {
	if !fault.Enabled() {
		t.Fatal("built with -tags faultinject but injection is not enabled")
	}
	defer fault.Reset()
	fault.Arm("test.point", errInjected, 0)
	if err := fault.Point("test.point"); !errors.Is(err, errInjected) {
		t.Errorf("armed point returned %v", err)
	}
	fault.Reset()
	if err := fault.Point("test.point"); err != nil {
		t.Errorf("disarmed point returned %v", err)
	}
}
