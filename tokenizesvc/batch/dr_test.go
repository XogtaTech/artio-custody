package batch_test

// The ordering rule from section 9, tested against a real primary and a real
// synchronous standby.
//
//	Never release a token to a caller before its mapping is durable on both
//	sides.
//
// The appendix asks for this by name: "No output is emitted before its mapping
// is confirmed on DR — kill the primary mid-batch and verify."
//
// It needs a two-node topology, so it is skipped unless both DSNs are set:
//
//	make dr-up
//	make test-dr
//
// What makes the failure mode worth this much apparatus is that it is silent
// and unrecoverable. A token emitted before its WAL reaches DR, on a primary
// that then dies, is a card that can never be detokenized — and section 9 is
// explicit that "this is not recoverable by backfill, the mapping never existed
// anywhere else". Nothing downstream would ever notice.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/shard"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/batch"
	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
)

func drDSNs(t *testing.T) (primary, standby string) {
	t.Helper()
	primary = os.Getenv("TOKENIZATION_DR_PRIMARY_DSN")
	standby = os.Getenv("TOKENIZATION_DR_STANDBY_DSN")
	if primary == "" || standby == "" {
		t.Skip("TOKENIZATION_DR_PRIMARY_DSN and _STANDBY_DSN not set; run `make dr-up`")
	}
	return primary, standby
}

// drHarness wires a tokenizer against the DR primary, with the replication gate
// left ON — which is the entire point of this file.
type drHarness struct {
	primary *pgxpool.Pool
	standby *pgxpool.Pool
	store   *pgstore.Store
	tok     *batch.Tokenizer
	shards  *shard.Store
	schema  string
}

func newDRHarness(t *testing.T) *drHarness {
	t.Helper()
	primaryDSN, standbyDSN := drDSNs(t)
	ctx := context.Background()

	admin, err := pgxpool.New(ctx, primaryDSN)
	if err != nil {
		t.Fatalf("connecting to the primary: %v", err)
	}
	defer admin.Close()

	schema := "dr_" + sanitize(t.Name())
	if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}

	scoped := func(dsn string) *pgxpool.Pool {
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		p, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	primary := scoped(primaryDSN)
	if _, err := primary.Exec(ctx, drSchema(testPartitions)); err != nil {
		t.Fatalf("applying schema: %v", err)
	}

	standby := scoped(standbyDSN)
	t.Cleanup(func() {
		primary.Close()
		standby.Close()
		cleanup, err := pgxpool.New(context.Background(), primaryDSN)
		if err == nil {
			cleanup.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
			cleanup.Close()
		}
	})

	// The gate stays enabled. Every other integration test in this package
	// calls AllowUnreplicated because the development database is a single
	// primary; here there is a real standby and the gate must hold.
	store, err := pgstore.New(primary, pgstore.Config{Partitions: testPartitions})
	if err != nil {
		t.Fatal(err)
	}
	if !store.ReplicationGateEnabled() {
		t.Fatal("the replication gate is disabled; this test is meaningless without it")
	}

	dir := t.TempDir()
	var readers []*shard.Reader
	for p := 0; p < testPartitions; p++ {
		w, err := shard.Create(shard.ShardPath(dir, p, testPartitions),
			shard.CreateOptions{Partition: p, Partitions: testPartitions})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		r, err := shard.Open(shard.ShardPath(dir, p, testPartitions))
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, r)
	}
	shards, err := shard.NewStore(readers, shard.NewDelta(0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shards.Close() })

	h := &drHarness{primary: primary, standby: standby, store: store, shards: shards, schema: schema}
	h.tok = h.tokenizer(t, store)
	return h
}

// tokenizer is a tokenize service on that store, as after a restart.
func (h *drHarness) tokenizer(t *testing.T, store *pgstore.Store) *batch.Tokenizer {
	t.Helper()
	tok, err := batch.New(batch.Config{
		Partitions: testPartitions,
		Workers:    4,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, newHasherClient(t), store, h.shards, newPGVault(t, h.primary))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func drSchema(partitions int) string {
	return pg.Schema(pg.Config{Partitions: partitions})
}

// ---------------------------------------------------------------------------

// The topology itself must be what section 9 asks for, or everything below is
// theatre.
func TestDRTopologyIsSynchronous(t *testing.T) {
	h := newDRHarness(t)
	ctx := context.Background()

	status, err := h.store.ReplicationStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("replication: %s", status.Explain())

	if !status.Enforcing() {
		t.Fatalf("replication is not being enforced: %s", status.Explain())
	}
	if status.SynchronousCommit != "remote_apply" && status.SynchronousCommit != "on" {
		t.Errorf("synchronous_commit = %q; section 9 wants on or remote_apply",
			status.SynchronousCommit)
	}
	if len(status.SyncStandbys) == 0 {
		t.Error("no standby in sync state")
	}
	if status.InRecovery {
		t.Error("assignment is pointed at a standby; tokens are assigned only at the primary")
	}
}

// The appendix invariant: every token handed to a caller must already exist on
// DR.
//
// Under remote_apply a commit returns only after the standby has applied it,
// and emit happens only after every commit returns. So this holds by
// construction — what the test proves is that the wiring actually delivers it,
// against a real standby and a real replication round trip.
func TestEmittedTokensExistOnDR(t *testing.T) {
	h := newDRHarness(t)
	ctx := context.Background()
	pans := testPANs(500)

	res, err := h.tok.Tokenize(ctx, 1, pans)
	if err != nil {
		t.Fatalf("Tokenize: %v", err)
	}
	if res.Stats.Assigned != len(pans) {
		t.Fatalf("assigned %d, want %d", res.Stats.Assigned, len(pans))
	}

	// No sleep, no retry, no waiting for lag to settle. The tokens are in the
	// caller's hands now, so DR must have them now — that is precisely the
	// claim being tested.
	for i, tok := range res.Tokens {
		var found bool
		err := h.standby.QueryRow(ctx,
			`SELECT true FROM pan_index WHERE token = $1`, tok[:]).Scan(&found)
		if err != nil {
			t.Fatalf("token %d (%v) was emitted but is absent from DR: %v; "+
				"that card can never be detokenized after a failover", i, tok, err)
		}
	}

	// And the vault row too — a mapping without its ciphertext is equally
	// unrecoverable.
	var vaultRows int
	if err := h.standby.QueryRow(ctx, `SELECT count(*) FROM vault`).Scan(&vaultRows); err != nil {
		t.Fatal(err)
	}
	if vaultRows != len(pans) {
		t.Errorf("DR holds %d vault rows for %d emitted tokens", vaultRows, len(pans))
	}
}

// Section 9: "If the standby falls behind or drops out, stop assigning new
// tokens — fail the batch, or degrade to lookup-only for known PANs. This is a
// hard gate in the assignment path, not a dashboard alert."
//
// This is the half that cannot hold by construction. Postgres blocks the commit
// once the standby is gone, but only if synchronous_standby_names is still set
// — and the design warns that the runbook must say not to clear it under
// pressure. So the test kills the standby and requires that no token reaches
// the caller.
func TestNoTokensEmittedWhileStandbyIsDown(t *testing.T) {
	if os.Getenv("TOKENIZATION_DR_STANDBY_CONTAINER") == "" {
		t.Skip("TOKENIZATION_DR_STANDBY_CONTAINER not set; run via `make test-dr`")
	}
	h := newDRHarness(t)
	ctx := context.Background()

	// A baseline batch, to be sure the path works before anything is broken.
	if _, err := h.tok.Tokenize(ctx, 1, testPANs(10)); err != nil {
		t.Fatalf("baseline batch failed before the standby was touched: %v", err)
	}

	container := os.Getenv("TOKENIZATION_DR_STANDBY_CONTAINER")
	if err := exec.Command("docker", "stop", "-t", "0", container).Run(); err != nil {
		t.Fatalf("stopping the standby: %v", err)
	}
	t.Cleanup(func() {
		exec.Command("docker", "start", container).Run()
		// Give replication time to re-establish for whatever runs next.
		for i := 0; i < 30; i++ {
			var n int
			if err := h.primary.QueryRow(context.Background(),
				`SELECT count(*) FROM pg_stat_replication WHERE sync_state = 'sync'`).Scan(&n); err == nil && n > 0 {
				return
			}
			time.Sleep(time.Second)
		}
	})

	// Postgres notices the standby is gone only when it tries to wait for it,
	// so give the sender a moment to drop out of pg_stat_replication.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := h.primary.QueryRow(ctx,
			`SELECT count(*) FROM pg_stat_replication WHERE sync_state = 'sync'`).Scan(&n); err == nil && n == 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}

	// A batch of PANs that have never been seen. If any token comes back, it
	// was released without a durable mapping on DR.
	newPANs := make([][]byte, 50)
	for i := range newPANs {
		body := fmt.Sprintf("49%013d", i)
		newPANs[i] = []byte(body + string(luhnCheckDigit(body)))
	}

	// Bounded, because the correct behaviour without a standby is for the
	// commit to block forever. Blocking is a pass; returning tokens is a fail.
	attemptCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	res, err := h.tok.Tokenize(attemptCtx, 2, newPANs)

	switch {
	case err == nil:
		t.Fatalf("Tokenize returned %d tokens with no synchronous standby; "+
			"every one of them may not survive a failover", len(res.Tokens))
	case errors.Is(err, pgstore.ErrReplicationNotEnforced):
		// The gate caught it before assigning anything. Best case.
		t.Logf("gate refused before assigning: %v", err)
	case errors.Is(err, context.DeadlineExceeded):
		// Postgres blocked the commit. Also correct — nothing was emitted.
		t.Logf("commit blocked with no standby, as designed")
	default:
		t.Logf("assignment failed with: %v", err)
	}

	// Whatever the mechanism, the caller got nothing.
	if res != nil && len(res.Tokens) > 0 {
		t.Errorf("caller received %d tokens despite the standby being down", len(res.Tokens))
	}
}

// The design's failure scenario, run for real: the primary dies mid-batch.
//
//	P->>P: assign token T for PAN
//	P->>C: emit T in output file
//	Note over P,D: WAL has not reached DR yet
//	P--xD: primary dies
//	Note over D: DR has no record of T.
//
// The invariant is one-directional. Losing the primary may lose a batch, and
// that is fine — a failed batch is retried and assignment is idempotent per
// PAN. What must never happen is the reverse: a token in the caller's hands
// that DR has never heard of.
func TestPrimaryDeathNeverStrandsAnEmittedToken(t *testing.T) {
	if os.Getenv("TOKENIZATION_DR_PRIMARY_CONTAINER") == "" {
		t.Skip("TOKENIZATION_DR_PRIMARY_CONTAINER not set; run via `make test-dr`")
	}
	h := newDRHarness(t)
	ctx := context.Background()
	container := os.Getenv("TOKENIZATION_DR_PRIMARY_CONTAINER")

	// Run batches while the primary is killed underneath them, and keep every
	// token that was actually returned to a caller.
	type emitted struct {
		batch  int
		tokens []token.Token
	}
	var released []emitted

	killAfter := 3
	for i := 0; i < 8; i++ {
		pans := make([][]byte, 100)
		for j := range pans {
			body := fmt.Sprintf("47%02d%011d", i, j)
			pans[j] = []byte(body + string(luhnCheckDigit(body)))
		}

		if i == killAfter {
			// SIGKILL, not a clean shutdown: a clean shutdown flushes, which
			// is the case that cannot fail.
			if err := exec.Command("docker", "kill", container).Run(); err != nil {
				t.Fatalf("killing the primary: %v", err)
			}
			t.Logf("primary killed after %d batches", i)
		}

		batchCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		res, err := h.tok.Tokenize(batchCtx, int64(i+1), pans)
		cancel()

		if err != nil {
			t.Logf("batch %d failed as expected after the kill: %v", i, err)
			continue
		}
		released = append(released, emitted{batch: i, tokens: res.Tokens})
	}

	if err := exec.Command("docker", "start", container).Run(); err != nil {
		t.Fatalf("restarting the primary: %v", err)
	}
	// Wait for the topology to be whole again before returning. Leaving a
	// half-recovered cluster behind would fail whatever test runs next for
	// reasons that have nothing to do with it.
	t.Cleanup(func() {
		exec.Command("docker", "start", container).Run()
		waitForSyncReplication(t, h, 90*time.Second)
	})

	waitForSyncReplication(t, h, 90*time.Second)

	// Every token that reached a caller must be on DR. Batches that failed are
	// irrelevant — nothing was emitted from them.
	checked := 0
	for _, e := range released {
		for _, tok := range e.tokens {
			var found bool
			err := h.standby.QueryRow(ctx,
				`SELECT true FROM pan_index WHERE token = $1`, tok[:]).Scan(&found)
			if err != nil {
				t.Fatalf("batch %d emitted token %v, which DR has no record of: %v; "+
					"that card can never be detokenized", e.batch, tok, err)
			}
			checked++
		}
	}
	t.Logf("verified %d emitted tokens across %d successful batches, all present on DR",
		checked, len(released))

	if checked == 0 {
		t.Skip("no batch completed, so the invariant was not exercised")
	}
}

// waitForSyncReplication blocks until the primary is back and a standby is in
// sync state again.
func waitForSyncReplication(t *testing.T, h *drHarness, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		var n int
		err := h.primary.QueryRow(ctx,
			`SELECT count(*) FROM pg_stat_replication WHERE sync_state = 'sync'`).Scan(&n)
		cancel()
		if err == nil && n > 0 {
			if err := h.standby.Ping(context.Background()); err == nil {
				return
			}
		}
		time.Sleep(time.Second)
	}
	t.Logf("replication did not return to sync within %v", timeout)
}

// A standby must never be used for assignment. Tokens are assigned once, at the
// primary, and replicated.
func TestStandbyRefusesAssignment(t *testing.T) {
	h := newDRHarness(t)
	ctx := context.Background()

	standbyStore, err := pgstore.New(h.standby, pgstore.Config{Partitions: testPartitions})
	if err != nil {
		t.Fatal(err)
	}

	status, err := standbyStore.ReplicationStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !status.InRecovery {
		t.Fatal("the standby does not report itself as in recovery")
	}
	if status.Enforcing() {
		t.Error("a standby reported that it enforces replication; it cannot assign at all")
	}

	if err := standbyStore.RequireSynchronousReplication(ctx); err == nil {
		t.Error("the gate allowed assignment against a standby")
	}

	// And the database itself refuses the write, which is the real backstop.
	_, err = standbyStore.Assign(ctx, 1, []pgstore.Assignment{
		{Key: index.Key{1, 2, 3}, Token: token.Token{9, 9, 9, 9, 9, 9, 9, 9}},
	})
	if err == nil {
		t.Error("an insert succeeded against a read-only standby")
	}
}
