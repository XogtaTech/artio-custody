// Command compact folds the delta into a new generation of shards.
//
// # Why this exists
//
// The lookup structure is "shards up to watermark W, union delta above it", and
// section 8 is explicit that the delta is a correctness dependency rather than a
// cache: it must hold every mapping assigned since the last compaction, because
// a false "this PAN is new" verdict costs a duplicate token that nothing
// downstream will catch.
//
// core/shard has always been able to compact. Nothing ran it. Store.Compact was
// reachable only from tests, so on a deployment that has never rotated, W stays
// 0, the shard files stay empty, and the delta is the entire index — held in
// memory and rebuilt from Postgres on every start.
//
// That is survivable and then suddenly is not. Measured on a store holding
// 22.2M mappings with W=0: the delta occupies 1.43 GiB of the tokenize service
// and takes 14.7s to rebuild at startup, against 0.5s at 1.26M. Both scale with
// the portfolio, so at 500M cards it is tens of gigabytes of resident memory and
// minutes of startup — minutes during which the service cannot answer, which
// makes an ordinary restart or failover an outage that grows with the business.
//
// # Why a separate binary
//
// Same reasoning as rotatesvc, opposite privilege. Rotation has to hold the DEK
// and k_index together and is quarantined for that reason. Compaction holds
// neither: it merges index keys and tokens that were computed long ago, and no
// PAN passes through it in any form. It needs Postgres, the shard directory, and
// nothing else — so it should not run inside a service that does hold secrets,
// and it should be visibly incapable of decrypting anything.
//
// # Order of operations
//
// Write the new generation, publish it, then advance the watermark. The order is
// not stylistic: a watermark ahead of the shards means the next rebuild skips
// rows that were never folded in, and those PANs come back as "new" and are
// tokenized a second time. Publishing is a rename per partition, so a failure
// before it leaves the previous generation serving and a failure after it leaves
// the watermark behind the shards — which only costs a re-read.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pci.internal/tokenization/core/shard"
	"pci.internal/tokenization/tokenizesvc/pgstore"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "compact:", err)
		os.Exit(1)
	}
}

func run() error {
	dsn := flag.String("dsn", os.Getenv("TOKENIZE_DSN"), "Postgres DSN")
	shardDir := flag.String("shard-dir", "", "directory holding the current shard generation")
	outDir := flag.String("out-dir", "", "directory for the new generation (default: alongside, then swapped in)")
	partitions := flag.Int("partitions", 8, "shard partitions; must match the service")
	dryRun := flag.Bool("dry-run", false, "report what would be folded and exit without writing")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	if *dsn == "" {
		return errors.New("no database configured: set TOKENIZE_DSN or pass -dsn")
	}
	if *shardDir == "" {
		return errors.New("no shard directory: pass -shard-dir")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()

	pool, err := pgxpool.New(ctx, *dsn)
	if err != nil {
		return fmt.Errorf("connecting to Postgres: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("pinging Postgres: %w", err)
	}

	store, err := pgstore.New(pool, pgstore.Config{Partitions: *partitions})
	if err != nil {
		return err
	}

	watermark, err := store.Watermark(ctx)
	if err != nil {
		return err
	}

	// The same two steps the service takes at startup, and for the same
	// reason: the delta this folds in has to be the complete set of mappings
	// above the watermark, or compaction writes shards that are missing rows
	// while the watermark says they are covered.
	delta := shard.NewDelta(watermark)
	shards, err := shard.OpenStore(*shardDir, delta)
	if err != nil {
		return fmt.Errorf("opening shards in %s: %w", *shardDir, err)
	}
	defer shards.Close()

	start := time.Now()
	if err := delta.Rebuild(store, watermark); err != nil {
		return fmt.Errorf("rebuilding the delta above watermark %d: %w", watermark, err)
	}
	log.Info("delta rebuilt",
		"watermark", watermark, "mappings", delta.Len(),
		"highest_token_id", delta.Highest(), "duration", time.Since(start))

	if delta.Len() == 0 {
		log.Info("nothing to compact; the shards already cover every mapping")
		return nil
	}
	if *dryRun {
		log.Info("dry run: stopping before anything is written",
			"would_fold", delta.Len(), "would_advance_watermark_to", delta.Highest())
		return nil
	}

	dir := *outDir
	if dir == "" {
		dir = *shardDir + ".next"
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("creating %s: %w", dir, err)
	}

	start = time.Now()
	newWatermark, err := shards.Compact(dir)
	if err != nil {
		return fmt.Errorf("compacting into %s: %w", dir, err)
	}
	log.Info("new generation written",
		"dir", dir, "watermark", newWatermark, "duration", time.Since(start))

	// Publish. Compact leaves each partition as a .new file precisely so that
	// this step is the only moment the new generation becomes visible.
	for p := 0; p < *partitions; p++ {
		path := shard.ShardPath(dir, p, *partitions)
		if err := os.Rename(path+".new", path); err != nil {
			return fmt.Errorf("publishing partition %d: %w", p, err)
		}
	}
	log.Info("generation published", "partitions", *partitions)

	// Last, so that a crash anywhere above leaves the watermark behind the
	// shards rather than ahead of them.
	if err := store.AdvanceWatermark(ctx, newWatermark); err != nil {
		return fmt.Errorf("advancing the watermark to %d: %w", newWatermark, err)
	}
	log.Info("watermark advanced", "watermark", newWatermark)

	log.Info("compaction complete — restart the tokenize service against the new "+
		"generation to pick it up",
		"shard_dir", dir, "folded", delta.Len(),
		"previous_dir", filepath.Clean(*shardDir))
	return nil
}
