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

	"github.com/xogtatech/snook-custody/core/hmacwire"
	"github.com/xogtatech/snook-custody/core/obs"
	"github.com/xogtatech/snook-custody/core/shard"
	"github.com/xogtatech/snook-custody/tokenizesvc/api"
	"github.com/xogtatech/snook-custody/tokenizesvc/batch"
	"github.com/xogtatech/snook-custody/tokenizesvc/pgstore"
	"github.com/xogtatech/snook-custody/tokenizesvc/vaultclient"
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

		requireLuhn = flag.Bool("require-luhn", false,
			"reject rows whose check digit does not validate")
		allowUnreplicated = flag.Bool("dev-allow-unreplicated", false,
			"assign tokens without a confirmed synchronous standby — "+
				"development and initial load only, never steady state")

		logLevel  = flag.String("log-level", "", "debug, info, warn or error (default info, or LOG_LEVEL)")
		logFormat = flag.String("log-format", "", "json or text (default json, or LOG_FORMAT)")
		adminAddr = flag.String("admin-addr", "",
			"listener for /metrics, /live and /ready; empty disables it (or ADMIN_ADDR)")
	)
	flag.Parse()

	rt := obs.NewRuntime(obs.RuntimeConfig{
		Service: "tokenize", LogLevel: *logLevel, LogFormat: *logFormat, AdminAddr: *adminAddr,
	})
	log := rt.Log
	slog.SetDefault(log)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rt.Shutdown(ctx)
	}()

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

	apiServer, err := api.NewServer(api.Config{
		MicroBatchWindow: *microBatchWindow,
		MaxMicroBatch:    *maxMicroBatch,
		Logger:           log,
		Metrics:          rt.Metrics,
		Observe:          rt.Options(),
	}, hmacClient, tokenizer, shards, store)
	if err != nil {
		return err
	}
	defer apiServer.Close()

	// Readiness: the database and the vault upstream. The HMAC service has
	// no probe on its socket protocol; a failed hash surfaces on the first
	// request, and the error metric shows it.
	rt.Ready.Add("database", func(ctx context.Context) error { return pool.Ping(ctx) })
	rt.Ready.Add("vault", func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, *vaultEndpoint+"/live", nil)
		if err != nil {
			return err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("vault answered %d", resp.StatusCode)
		}
		return nil
	})
	if err := rt.ServeAdmin(); err != nil {
		return fmt.Errorf("admin listener: %w", err)
	}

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
