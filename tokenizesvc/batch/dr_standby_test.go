package batch_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
)

// Which standby counts (pgstore/standby.go), with real ones.

var cards atomic.Int64

// newCards are ones the vault has not seen.
func newCards(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		body := fmt.Sprintf("47%013d", cards.Add(1))
		out[i] = []byte(body + string(luhnCheckDigit(body)))
	}
	return out
}

func drDocker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// again is how long until cards are taken again, and how much of that is not the time
// PostgreSQL itself needs to have its standby in sync.
func (h *drHarness) again(t *testing.T, what string) {
	t.Helper()
	ctx := context.Background()
	start := time.Now()
	var synced time.Duration
	for refused := 0; ; refused++ {
		var in bool
		if synced == 0 && h.primary.QueryRow(ctx,
			`SELECT EXISTS (SELECT FROM pg_stat_replication WHERE sync_state = 'sync')`).Scan(&in) == nil && in {
			synced = time.Since(start)
		}
		_, err := h.tok.Tokenize(ctx, 1, newCards(2))
		if err == nil {
			took := time.Since(start)
			t.Logf("%s: the first batch went through after %v, with %d refused before it; PostgreSQL had it in sync after %v",
				what, took.Round(time.Millisecond), refused, synced.Round(time.Millisecond))
			if took-synced > 3*time.Second {
				t.Errorf("%s: %v longer than PostgreSQL needed", what, took-synced)
			}
			return
		}
		if !errors.Is(err, pgstore.ErrReplicationNotEnforced) || time.Since(start) > time.Minute {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDRABusyPairIsNeverRefused(t *testing.T) {
	h := newDRHarness(t)
	ctx := context.Background()
	h.again(t, "a new service")
	end := time.Now().Add(6 * time.Second)
	var batches atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(end) {
				if _, err := h.tok.Tokenize(ctx, 1, newCards(4)); err != nil {
					t.Errorf("a healthy pair refused: %v", err)
					return
				}
				batches.Add(1)
			}
		}()
	}
	wg.Wait()
	t.Logf("%d batches of four new cards", batches.Load())
}

func TestDRAStandbyThatConnectsAgain(t *testing.T) {
	primary := os.Getenv("TOKENIZATION_DR_PRIMARY_CONTAINER")
	h := newDRHarness(t)
	ctx := context.Background()
	h.again(t, "a new service")
	if _, err := h.primary.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_replication`); err != nil {
		t.Fatal(err)
	}
	h.again(t, "its connection was cut")
	if primary == "" {
		t.Skip("TOKENIZATION_DR_PRIMARY_CONTAINER not set; run via `make test-dr`")
	}
	drDocker(t, "restart", primary)
	for h.primary.Ping(ctx) != nil {
		time.Sleep(100 * time.Millisecond)
	}
	h.again(t, "the primary restarted")
}

// The primary's host comes back from an image taken before the standby had its newest
// rows. PostgreSQL has that standby in sync and confirms every commit; it will never
// apply one. No card gets a token there.
func TestAnOlderImageAssignsNothing(t *testing.T) {
	primary, standby := os.Getenv("TOKENIZATION_DR_PRIMARY_CONTAINER"), os.Getenv("TOKENIZATION_DR_STANDBY_CONTAINER")
	if primary == "" || standby == "" {
		t.Skip("run `make dr-up test-older-image`")
	}
	h := newDRHarness(t)
	ctx := context.Background()
	up := func() {
		t.Helper()
		drDocker(t, "start", primary)
		for i := 0; h.primary.Ping(ctx) != nil; i++ {
			if i > 300 {
				t.Fatal("the primary did not start")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	h.again(t, "before the image")
	// The standby asks for WAL from the start of its segment, so what follows stays in one.
	for _, sql := range []string{`CREATE TABLE older (g text)`, `SELECT pg_switch_wal()`} {
		if _, err := h.primary.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	image := filepath.Join(t.TempDir(), "image")
	drDocker(t, "stop", primary)
	drDocker(t, "cp", "-a", primary+":/var/lib/postgresql/data", image)
	up()
	h.again(t, "after it")
	if _, err := h.tok.Tokenize(ctx, 1, newCards(500)); err != nil {
		t.Fatal(err)
	}
	drDocker(t, "stop", primary)
	img := drDocker(t, "inspect", "-f", "{{.Config.Image}}", primary)
	drDocker(t, "run", "--rm", "--volumes-from", primary, img, "sh", "-c", "rm -rf /var/lib/postgresql/data/*")
	drDocker(t, "cp", "-a", image+"/.", primary+":/var/lib/postgresql/data")
	drDocker(t, "run", "--rm", "--volumes-from", primary, img, "sh", "-c",
		"chown -R postgres /var/lib/postgresql/data && chmod 0700 /var/lib/postgresql/data")
	drDocker(t, "exec", standby, "psql", "-U", "postgres", "-qc", "ALTER SYSTEM SET wal_retrieve_retry_interval = '50ms'")
	drDocker(t, "exec", standby, "psql", "-U", "postgres", "-qc", "SELECT pg_reload_conf()")
	up()
	// What is cleaned up after the test would wait for this standby for ever.
	t.Cleanup(func() {
		drDocker(t, "exec", primary, "psql", "-U", "postgres", "-qc", "ALTER SYSTEM SET synchronous_standby_names = ''")
		drDocker(t, "exec", primary, "psql", "-U", "postgres", "-qc", "SELECT pg_reload_conf()")
	})

	rows := func() (n int) {
		if err := h.primary.QueryRow(ctx, `SELECT count(*) FROM pan_index`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := rows()
	end := time.Now().Add(25 * time.Second)
	var refused, ahead atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(end) {
				st, err := h.store.ReplicationStatus(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				ahead.Add(int64(len(st.AheadStandbys)))
				if _, err := h.tok.Tokenize(ctx, 1, newCards(1)); !errors.Is(err, pgstore.ErrReplicationNotEnforced) {
					t.Errorf("a card on a primary from an older image: %v", err)
					return
				}
				refused.Add(1)
			}
		}()
	}
	for time.Now().Before(end) { // its own writes take it past the standby
		tx, err := h.primary.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SET LOCAL synchronous_commit = local`)
		if err == nil {
			_, err = tx.Exec(ctx, `INSERT INTO older SELECT md5(g::text) FROM generate_series(1, 20) g`)
		}
		if err := errors.Join(err, tx.Commit(ctx)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	wg.Wait()
	t.Logf("%d batches refused; PostgreSQL had its standby in sync, and ahead, %d times when asked", refused.Load(), ahead.Load())
	if ahead.Load() == 0 {
		t.Error("it was never in sync, so nothing was tested")
	}
	if n := rows(); n != before {
		t.Errorf("%d cards were taken", n-before)
	}
}
