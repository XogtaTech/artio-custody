// Command tokenize runs the tokenize service.
//
// It holds no key material of its own. Hashing goes to the HMAC service over a
// unix socket — section 4 keeps k_index away from anything that parses
// attacker-influenced input — and sealing goes to the vault service, which owns
// the DEK. What this process holds is the lookup structure and the connection
// to the system of record.
//
// Startup order matters here too, though for a different reason than the
// key-holding services:
//
//  1. Connect to Postgres and read the delta watermark.
//  2. Open the shards, then rebuild the delta from Postgres above the
//     watermark.
//  3. Only then serve.
//
// Step 2 before step 3 is section 8's correctness requirement. The delta is not
// a cache: a false "this PAN is new" costs a duplicate token, so the lookup
// structure must be complete before the first request is answered. Serving with
// an unrebuilt delta silently re-tokenizes every PAN assigned since the last
// compaction.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pci.internal/tokenization/core/hmacwire"
	"pci.internal/tokenization/core/shard"
	"pci.internal/tokenization/fileio"
	"pci.internal/tokenization/tokenizesvc/api"
	"pci.internal/tokenization/tokenizesvc/batch"
	"pci.internal/tokenization/tokenizesvc/pgstore"
	"pci.internal/tokenization/tokenizesvc/vaultclient"
)

func main() {
	if err := run(); err != nil {
		slog.Error("tokenize service failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		addr       = flag.String("addr", "127.0.0.1:8081", "listen address")
		dsn        = flag.String("dsn", os.Getenv("TOKENIZE_DSN"), "Postgres DSN")
		hmacSocket = flag.String("hmac-socket", "/run/tokenization/hmac.sock",
			"unix socket of the HMAC service")
		shardDir = flag.String("shard-dir", "/var/lib/tokenization/shards",
			"directory holding the sorted shards")
		partitions = flag.Int("partitions", 64,
			"partition count; must match the schema and the shards")
		workers = flag.Int("workers", 0,
			"parallelism across every stage; defaults to GOMAXPROCS")

		vaultEndpoint = flag.String("vault-endpoint", "http://127.0.0.1:8443",
			"vault service base URL")
		vaultCredential = flag.String("vault-credential", os.Getenv("VAULT_CREDENTIAL"),
			"credential for the vault service; provisioned with store only")

		microBatchWindow = flag.Duration("micro-batch-window", 10*time.Millisecond,
			"how long a new PAN waits to be batched (design section 6)")
		maxMicroBatch = flag.Int("max-micro-batch", 500,
			"fire a micro-batch early once this many are queued")

		dualWriteTable = flag.String("dual-write-table", "",
			"during a rotation, also record assignments in this generation "+
				"(design section 10.1 step A2)")
		dualWriteKeyVersion = flag.Int("dual-write-key-version", 0,
			"k_index version for the generation being built; the HMAC service "+
				"must have it loaded")

		// File mode (design section 5, the dominant path). When -file-in is set,
		// the process runs one file through the batch engine and exits instead of
		// serving. The parser runs here, in the process that holds no key.
		fileIn      = flag.String("file-in", "", "tokenize this parquet/avro file and exit (section 5)")
		fileOut     = flag.String("file-out", "", "write the tokenized file here; format must match -file-in")
		panColumn   = flag.String("pan-column", "pan", "name of the PAN column in the input file")
		tokenColumn = flag.String("token-column", "token", "name of the token column in the output file")
		fileBatch   = flag.Int("file-batch", fileio.DefaultBatchRows, "rows per batch in file mode")
		batchIDBase = flag.Int64("batch-id-base", 0, "batch_id of the first batch in file mode")

		requireLuhn = flag.Bool("require-luhn", false,
			"reject rows whose check digit does not validate")
		allowUnreplicated = flag.Bool("dev-allow-unreplicated", false,
			"assign tokens without a confirmed synchronous standby — "+
				"development and initial load only, never steady state")

		logLevel = flag.String("log-level", "info", "debug, info, warn or error")
	)
	flag.Parse()

	log := newLogger(*logLevel)
	slog.SetDefault(log)

	if *dsn == "" {
		return errors.New("no database configured: set TOKENIZE_DSN or pass -dsn")
	}
	if *vaultCredential == "" {
		return errors.New("no vault credential configured: set VAULT_CREDENTIAL")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Postgres.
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
	if *allowUnreplicated {
		// Section 9 permits this for the initial load, which runs async with a
		// single verification barrier at the end. It is not permitted for
		// steady state, and saying so loudly is the least this can do.
		log.Warn("replication gate disabled — every token assigned in this mode " +
			"may not survive a failover, and nothing downstream can tell")
		store = store.AllowUnreplicated()
	} else if err := store.RequireSynchronousReplication(ctx); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}

	watermark, err := store.Watermark(ctx)
	if err != nil {
		return err
	}

	// 2. Shards, then the delta. Order matters — see the package comment.
	delta := shard.NewDelta(watermark)
	shards, err := shard.OpenStore(*shardDir, delta)
	if err != nil {
		return fmt.Errorf("opening shards in %s: %w", *shardDir, err)
	}
	defer shards.Close()

	if missing := shards.MissingPartitions(); len(missing) > 0 {
		log.Warn("some partitions have no shard file; "+
			"everything in them resolves from the delta until the next compaction",
			"partitions", missing)
	}

	rebuildStart := time.Now()
	if err := delta.Rebuild(store, watermark); err != nil {
		return fmt.Errorf("rebuilding the delta above watermark %d: %w", watermark, err)
	}
	log.Info("delta rebuilt",
		"watermark", watermark,
		"mappings", delta.Len(),
		"highest_token_id", delta.Highest(),
		"duration", time.Since(rebuildStart))

	// The HMAC service. One client per worker is the batch path's shape; the
	// API path shares one, which its mutex makes safe.
	hmacClient, err := hmacwire.Dial(*hmacSocket, 30*time.Second)
	if err != nil {
		return fmt.Errorf("connecting to the HMAC service: %w", err)
	}
	defer hmacClient.Close()

	vault, err := vaultclient.New(vaultclient.Config{
		Endpoint:   *vaultEndpoint,
		Credential: *vaultCredential,
	})
	if err != nil {
		return err
	}

	tokenizer, err := batch.New(batch.Config{
		Partitions:          *partitions,
		Workers:             *workers,
		RequireLuhn:         *requireLuhn,
		DualWriteTable:      *dualWriteTable,
		DualWriteKeyVersion: uint16(*dualWriteKeyVersion),
		Logger:              log,
	}, hmacClient, store, shards, vault)
	if err != nil {
		return err
	}

	// File mode: run one file and exit. This is the section 5 path — the parser
	// is here, in the process that holds no key.
	if *fileIn != "" {
		if *fileOut == "" {
			return errors.New("-file-in requires -file-out")
		}
		return runFileTokenize(log, tokenizer, fileTokenizeConfig{
			in: *fileIn, out: *fileOut,
			panCol: *panColumn, tokenCol: *tokenColumn,
			batchRows: *fileBatch, batchIDBase: *batchIDBase,
		})
	}

	apiServer, err := api.NewServer(api.Config{
		MicroBatchWindow: *microBatchWindow,
		MaxMicroBatch:    *maxMicroBatch,
		Logger:           log,
	}, hmacClient, tokenizer, shards, store)
	if err != nil {
		return err
	}
	defer apiServer.Close()

	// 3. Serve.
	srv := &http.Server{
		Addr:              *addr,
		Handler:           apiServer.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if *dualWriteTable != "" {
		log.Warn("dual-write is enabled — a rotation is in progress",
			"generation", *dualWriteTable, "k_index_version", *dualWriteKeyVersion)
	}

	log.Info("tokenize service listening",
		"addr", *addr,
		"partitions", *partitions,
		"shard_dir", *shardDir,
		"delta_mappings", delta.Len(),
		"replication_gate", store.ReplicationGateEnabled())

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case sig := <-stop:
		log.Info("shutting down", "signal", sig.String())
	case err := <-errCh:
		return err
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()
	return srv.Shutdown(shutdownCtx)
}

type fileTokenizeConfig struct {
	in, out          string
	panCol, tokenCol string
	batchRows        int
	batchIDBase      int64
}

// runFileTokenize is the section 5 flow end to end: read a file, hand each batch
// of PANs to the tokenizer (which hashes via the HMAC socket, merge-scans the
// shards, and assigns misses under the replication gate), and write the file
// back with the PAN column replaced by the token column.
//
// Emit-after-replication falls out of the engine: Tokenize returns only once its
// commits are confirmed by the synchronous standby, and only then is the batch's
// output written. A crash mid-file leaves a partial output and fully-committed,
// idempotent assignments — re-running produces the same tokens.
func runFileTokenize(log *slog.Logger, tokenizer *batch.Tokenizer, cfg fileTokenizeConfig) error {
	inFmt := fileio.DetectFormat(cfg.in)
	outFmt := fileio.DetectFormat(cfg.out)
	if inFmt == fileio.Unknown {
		return fmt.Errorf("cannot tell the format of %q from its extension (.parquet or .avro)", cfg.in)
	}
	if outFmt != inFmt {
		return fmt.Errorf("input is %s but output %q is %s; they must match", inFmt, cfg.out, outFmt)
	}

	// A signal-cancellable context: a file run can be long, and Ctrl-C should
	// stop it between batches, not corrupt one.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	inF, err := os.Open(cfg.in)
	if err != nil {
		return err
	}
	defer inF.Close()
	info, err := inF.Stat()
	if err != nil {
		return err
	}

	// Write to a temporary file and rename on success, so a failed or killed run
	// never leaves a half-written output that a downstream job might pick up.
	tmp := cfg.out + ".partial"
	outF, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cleanup := func() { outF.Close(); os.Remove(tmp) }

	// The transform callback. Null cells carry no PAN and must stay null, so they
	// are compacted out before tokenization and left out of the output value.
	batchIdx := cfg.batchIDBase
	fn := func(_ int64, pans [][]byte) ([]string, error) {
		out := make([]string, len(pans))
		real := make([][]byte, 0, len(pans))
		idx := make([]int, 0, len(pans))
		for i, p := range pans {
			if p != nil {
				real = append(real, p)
				idx = append(idx, i)
			}
		}
		if len(real) > 0 {
			res, err := tokenizer.Tokenize(ctx, batchIdx, real)
			if err != nil {
				return nil, err
			}
			for j, tk := range res.Tokens {
				out[idx[j]] = tk.String()
			}
		}
		batchIdx++
		return out, nil
	}

	start := time.Now()
	var st fileio.Stats
	switch inFmt {
	case fileio.Parquet:
		st, err = fileio.TransformParquet(inF, info.Size(), outF, cfg.panCol, cfg.tokenCol, cfg.batchRows, fn)
	case fileio.Avro:
		st, err = fileio.TransformAvro(inF, outF, cfg.panCol, cfg.tokenCol, cfg.batchRows, fn)
	}
	if err != nil {
		cleanup()
		return fmt.Errorf("tokenizing %s: %w", cfg.in, err)
	}
	if err := outF.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, cfg.out); err != nil {
		os.Remove(tmp)
		return err
	}

	log.Info("file tokenized",
		"in", cfg.in, "out", cfg.out, "format", inFmt.String(),
		"rows", st.Rows, "batches", st.Batches, "duration", time.Since(start))
	return nil
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	switch level {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}
