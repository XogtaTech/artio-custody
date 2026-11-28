package batch_test

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// A local throughput run against the harness: mint N fresh PANs in batches,
// then look the same PANs up. ARTIO_CUSTODY_LOAD_ROWS sets N (default 300000),
// ARTIO_CUSTODY_LOAD_BATCH the batch size (10000). Skipped unless both the DSN and
// ARTIO_CUSTODY_LOAD are set. Not a correctness test.
func TestLoadMintThenLookup(t *testing.T) {
	if os.Getenv("ARTIO_CUSTODY_LOAD") == "" {
		t.Skip("set ARTIO_CUSTODY_LOAD=1")
	}
	n, _ := strconv.Atoi(os.Getenv("ARTIO_CUSTODY_LOAD_ROWS"))
	if n == 0 {
		n = 300000
	}
	bs, _ := strconv.Atoi(os.Getenv("ARTIO_CUSTODY_LOAD_BATCH"))
	if bs == 0 {
		bs = 10000
	}
	h := newHarness(t)
	ctx := context.Background()
	pans := testPANs(n)
	run := func(label string) {
		start := time.Now()
		var assigned, hits int
		for lo := 0; lo < n; lo += bs {
			hi := min(lo+bs, n)
			res, err := h.tok.Tokenize(ctx, int64(lo/bs+1), pans[lo:hi])
			if err != nil {
				t.Fatal(err)
			}
			assigned += res.Stats.Assigned
			hits += res.Stats.ResolvedHot + res.Stats.ResolvedDB
		}
		d := time.Since(start)
		fmt.Printf("%s: %d rows in %v = %.0f rows/s (assigned %d, resolved %d) gomaxprocs=%d\n",
			label, n, d.Round(time.Millisecond), float64(n)/d.Seconds(), assigned, hits, runtime.GOMAXPROCS(0))
	}
	run("mint")
	run("lookup")
	run("lookup")
}
