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
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/hmacwire"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/core/shard"
	"github.com/xogtatech/artio-custody/core/tlsconf"
	"github.com/xogtatech/artio-custody/tokenizesvc/api"
	"github.com/xogtatech/artio-custody/tokenizesvc/batch"
	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
	"github.com/xogtatech/artio-custody/tokenizesvc/vaultclient"
	"github.com/xogtatech/artio-ingest/artio-obs"
)

// version is set at link time, as the estate release does:
//
//	-ldflags "-X main.version=1.3.0.1.0.0.0-1"
//
// In a platform release it is this repository's full version,
// <semver>.<platform>.<service pack>-<build>; a build any other way says dev.
var version = "dev"

func main() {
	if err := run(); err != nil {
		slog.Error("tokenize service failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		addr = flag.String("addr", "127.0.0.1:8081",
			"listen address; anything but a loopback address needs -client-ca")
		dsn        = flag.String("dsn", os.Getenv("TOKENIZE_DSN"), "Postgres DSN; one with a password is refused inline unless -allow-env-secrets: use -dsn-file")
		dsnFile    = flag.String("dsn-file", os.Getenv("TOKENIZE_DSN_FILE"), "file holding the Postgres DSN, owner-only; preferred to TOKENIZE_DSN when the DSN carries a password")
		hmacSocket = flag.String("hmac-socket", "/run/tokenization/hmac.sock",
			"unix socket of the HMAC service")
		hmacConns = flag.Int("hmac-conns", min(runtime.GOMAXPROCS(0), 16),
			"connections to the HMAC service; each carries one exchange at a time, "+
				"so this bounds how many batches hash concurrently")
		compactAfter = flag.Int("compact-after", 5_000_000,
			"compact the delta into the shards once it holds this many mappings; "+
				"0 disables the size trigger (a SIGTERM still compacts)")
		shardDir = flag.String("shard-dir", "/var/lib/tokenization/shards",
			"directory holding the sorted shards")
		partitions = flag.Int("partitions", 64,
			"partition count; must match the schema and the shards")
		workers = flag.Int("workers", 0,
			"parallelism across every stage; defaults to GOMAXPROCS")

		vaultEndpoint = flag.String("vault-endpoint", "",
			"vault service base URL, https (plain http only to a loopback address under -"+
				tlsconf.AllowLoopbackHTTPFlag+")")
		allowLoopbackHTTP = flag.Bool(tlsconf.AllowLoopbackHTTPFlag, false, tlsconf.AllowLoopbackHTTPUsage)
		vaultCredential   = flag.String("vault-credential", os.Getenv("VAULT_CREDENTIAL"),
			"credential for the vault service (provisioned with store only), inline; refused unless -allow-env-secrets: use -vault-credential-file")
		vaultCredentialFile = flag.String("vault-credential-file", os.Getenv("VAULT_CREDENTIAL_FILE"),
			"file holding the vault service credential, owner-only; preferred to VAULT_CREDENTIAL")
		requireSecretFiles = flag.Bool(keys.RequireSecretFilesFlag, false, keys.RequireSecretFilesUsage)
		allowEnvSecrets    = flag.Bool(keys.AllowEnvSecretsFlag, false, keys.AllowEnvSecretsUsage)

		microBatchWindow = flag.Duration("micro-batch-window", 10*time.Millisecond,
			"how long a new PAN waits to be batched (design section 6)")
		maxMicroBatch = flag.Int("max-micro-batch", 500,
			"fire a micro-batch early once this many are queued")

		dualWriteTable = flag.String("dual-write-table", "",
			"during a rotation, also record assignments in this generation "+
				"(design section 10.1 step A2)")
		keyVersion = flag.Int("key-version", 0,
			"k_index version of the live index; 0 means the one the database has for it, "+
				"or, until it knows, the only one the HMAC service has")
		dualWriteKeyVersion = flag.Int("dual-write-key-version", 0,
			"k_index version for the generation being built; the HMAC service "+
				"must have it loaded")

		requireLuhn = flag.Bool("require-luhn", false,
			"reject rows whose check digit does not validate")
		allowUnreplicated = flag.Bool("dev-allow-unreplicated", false,
			"assign tokens without a confirmed synchronous standby — "+
				"development and initial load only, never steady state")

		certFile = flag.String("tls-cert", "",
			"server certificate. Required unless -dev-allow-plaintext: card numbers "+
				"arrive on this listener")
		tlsKeyFile = flag.String("tls-key", "", "server private key for -tls-cert")
		clientCA   = flag.String("client-ca", "",
			"CA that signs client certificates; set, a caller must present one. "+
				"Required, with -tls-cert, unless -addr is a loopback address: this "+
				"service checks no other credential")
		devAllowPlaintext = flag.Bool("dev-allow-plaintext", false,
			"serve HTTP without TLS, for the single-host test environment only")
		vaultCA = flag.String("vault-ca", "",
			"CA this service verifies the vault service against. Needed whenever "+
				"-vault-endpoint is https, which it is whenever the two are not the same host")
		vaultClientCert = flag.String("vault-client-cert", "",
			"certificate this service presents to the vault service")
		vaultClientKey = flag.String("vault-client-key", "", "private key for -vault-client-cert")
		logLevel       = flag.String("log-level", "", "debug, info, warn or error (default info, or LOG_LEVEL)")
		logFormat      = flag.String("log-format", "", "json or text (default json, or LOG_FORMAT)")
		adminAddr      = flag.String("admin-addr", "",
			"listener for /metrics, /live and /ready; empty disables it (or ADMIN_ADDR)")
	)
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("tok-tokenize", version)
		return nil
	}

	rt := obs.NewRuntime(obs.RuntimeConfig{
		Service: "tokenize", LogLevel: *logLevel, LogFormat: *logFormat, AdminAddr: *adminAddr,
	})
	log := rt.Log
	slog.SetDefault(log)
	// Before any connection: a malformed HTTPS_PROXY is refused, and the
	// startup log records the proxy in use (redacted) or proxy=null.
	if _, err := netproxy.Startup(log); err != nil {
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rt.Shutdown(ctx)
	}()

	serveTLS := *certFile != "" || *tlsKeyFile != ""
	if err := checkListener(*addr, *clientCA, serveTLS); err != nil {
		return err
	}

	strict, err := keys.SecretFilesRequired(*requireSecretFiles, *allowEnvSecrets)
	if err != nil {
		return err
	}
	// The key version is stored as 16 bits; refuse a value that would wrap
	// rather than dual-write under a different version than the one named.
	if *dualWriteKeyVersion < 0 || *dualWriteKeyVersion > math.MaxUint16 {
		return fmt.Errorf("-dual-write-key-version must be between 0 and %d, got %d",
			math.MaxUint16, *dualWriteKeyVersion)
	}
	dualWriteVersion := uint16(*dualWriteKeyVersion)
	if *keyVersion < 0 || *keyVersion > math.MaxUint16 {
		return fmt.Errorf("-key-version must be between 0 and %d, got %d", math.MaxUint16, *keyVersion)
	}

	dbDSN, warn, err := keys.ResolveDSN(keys.TokenizeDSNSource, *dsn, *dsnFile, strict)
	if err != nil {
		return err
	}
	if warn != "" {
		log.Warn(warn, "env", keys.TokenizeDSNSource.Env)
	}
	keys.UnsetSecretEnv("TOKENIZE_DSN")
	if dbDSN == "" {
		return errors.New("no database configured: set TOKENIZE_DSN_FILE (or TOKENIZE_DSN, or pass -dsn-file)")
	}
	credential, credWarn, err := keys.ResolveSecret(keys.VaultCredentialSource, *vaultCredential, *vaultCredentialFile, strict)
	if err != nil {
		return err
	}
	if credWarn != "" {
		log.Warn(credWarn, "env", keys.VaultCredentialSource.Env)
	}
	keys.UnsetSecretEnv("VAULT_CREDENTIAL")
	if credential == "" {
		return errors.New("no vault credential configured: set VAULT_CREDENTIAL_FILE " +
			"(or VAULT_CREDENTIAL)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Postgres.
	pool, err := pgxpool.New(ctx, dbDSN)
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

	// Until the delta is built, nobody may change which generation the shards and
	// the table are: opened on either side of a rotation's swap, they would not
	// belong together. A swap in progress is waited for.
	releaseShards, err := shard.LockGeneration(*shardDir)
	if err != nil {
		return err
	}
	defer releaseShards()
	if err := shard.CheckSettled(*shardDir); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	if *dualWriteTable != "" {
		if err := store.RequireDualWriteTable(ctx, *dualWriteTable); err != nil {
			return err
		}
	}
	if err := store.PinIndex(ctx); err != nil {
		return err
	}

	// Which server this is, before the first row is read from it.
	if err := store.Begin(ctx); err != nil {
		return err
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

	// Before one is answered from them, and while nothing but the files is looked at.
	if err := store.CheckHistory(ctx, shards); err != nil {
		if errors.Is(err, pgstore.ErrOtherHistory) {
			return fmt.Errorf("refusing to start: %w. Move the files in %s away, run `tok-shardinit` for that directory, and start again: "+
				"the index is then read from the database", err, *shardDir)
		}
		return err
	}

	if missing := shards.MissingPartitions(); len(missing) > 0 {
		log.Warn("some partitions have no shard file; "+
			"everything in them resolves from the delta until the next compaction",
			"partitions", missing)
	}

	// The shards may stop short of the recorded watermark: those a rotation built
	// hold the rows up to its own, and compactions during it moved the recorded one
	// on. The rows in between are in neither unless they are read here.
	if held := shards.Watermark(); held < watermark {
		log.Info("the shards stop before the recorded watermark; reading the rows after theirs",
			"shards", held, "recorded", watermark)
		watermark = held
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
	releaseShards()

	// The HMAC service, as a pool. A single client is one connection behind
	// one mutex, and under load every batch queued on it while hmacsvc sat
	// idle. The batch path hashes its chunks concurrently across the pool and
	// the API path shares it.
	if *hmacConns < 1 {
		return fmt.Errorf("-hmac-conns must be at least 1, got %d", *hmacConns)
	}
	hmacClient, err := hmacwire.DialPool(*hmacSocket, *hmacConns, 30*time.Second)
	if err != nil {
		return fmt.Errorf("connecting to the HMAC service: %w", err)
	}
	defer hmacClient.Close()
	// The live index's k_index by its number, and what the service has now for it is what
	// every answer from here on is held to.
	liveVersion, err := liveKeyVersion(ctx, pool, uint16(*keyVersion))
	if err != nil {
		return err
	}
	hmacClient.Use(liveVersion)
	if err := hmacClient.Check(dualWriteVersion); err != nil {
		if liveVersion == 0 && errors.Is(err, hmacwire.StatusError{Status: hmacwire.StatusVersion}) {
			return fmt.Errorf("the HMAC service has more than one k_index, and this database does not know yet which one its index was built with: name it with -key-version: %w", err)
		}
		return fmt.Errorf("asking the HMAC service which k_index it holds: %w", err)
	}
	liveVersion = hmacClient.Version()
	hmacClient.Use(liveVersion)

	// Before a card is looked up: the wrong k_index finds none of them.
	if err := checkIndexKeys(ctx, log, store, hmacClient, liveVersion, *dualWriteTable, dualWriteVersion); err != nil {
		return err
	}

	loopbackHTTP, err := tlsconf.LoopbackHTTPAllowed(*allowLoopbackHTTP)
	if err != nil {
		return err
	}
	vaultTLS, err := clientTLS(*vaultEndpoint, *vaultCA, *vaultClientCert, *vaultClientKey, loopbackHTTP)
	if err != nil {
		return err
	}
	vault, err := vaultclient.New(vaultclient.Config{
		Endpoint:          *vaultEndpoint,
		Credential:        credential,
		TLS:               vaultTLS,
		AllowLoopbackHTTP: loopbackHTTP,
		Logger:            log,
	})
	if err != nil {
		return err
	}

	tokenizer, err := batch.New(batch.Config{
		Partitions:          *partitions,
		Workers:             *workers,
		RequireLuhn:         *requireLuhn,
		DualWriteTable:      *dualWriteTable,
		DualWriteKeyVersion: dualWriteVersion,
		Logger:              log,
		Metrics:             rt.Metrics,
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

	// Readiness: the HMAC service, with the k_index it had when this process
	// began, the database and the vault upstream.
	rt.Ready.Add("k_index", func(context.Context) error { return hmacClient.Check(dualWriteVersion) })
	rt.Ready.Add("database", func(ctx context.Context) error { return pool.Ping(ctx) })
	// Through the vault client, so the probe presents the same estate CA and
	// client certificate as the traffic it is vouching for. Built by hand with
	// http.DefaultClient it trusted nothing, and reported a healthy vault as
	// "certificate signed by unknown authority".
	rt.Ready.Add("vault", vault.Live)
	if err := rt.ServeAdmin(); err != nil {
		return fmt.Errorf("admin listener: %w", err)
	}

	// 3. Serve.
	if !serveTLS && !*devAllowPlaintext {
		return fmt.Errorf("refusing to accept card numbers over plaintext: " +
			"pass -tls-cert and -tls-key, or -dev-allow-plaintext on a single-host test environment")
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           apiServer.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if serveTLS {
		cfg, err := tlsconf.Server(*certFile, *tlsKeyFile, *clientCA)
		if err != nil {
			return err
		}
		srv.TLSConfig = cfg
	}

	if *dualWriteTable != "" {
		log.Warn("dual-write is enabled — a rotation is in progress",
			"generation", *dualWriteTable, "k_index_version", *dualWriteKeyVersion)
	}

	log.Info("tokenize service listening",
		"addr", *addr,
		"tls", serveTLS,
		"client_certificates", *clientCA != "",
		"partitions", *partitions,
		"shard_dir", *shardDir,
		"delta_mappings", delta.Len(),
		"replication_gate", store.ReplicationGateEnabled())

	// Compaction: fold the delta into the shards once it is large, so a
	// restart reloads mmap'd shards instead of replaying all of pan_index, and
	// the delta stops growing without bound. The store's assignment guard
	// serialises it against batches in flight.
	compactor := newCompactor(shards, store, *shardDir, *compactAfter, log)
	compactCtx, stopCompactor := context.WithCancel(context.Background())
	compactorDone := make(chan struct{})
	go func() {
		defer close(compactorDone)
		compactor.watch(compactCtx, 10*time.Second)
	}()
	// On every exit path, stop the watcher and wait for a compaction in
	// progress before the deferred shards.Close unmaps what it is reading.
	defer func() {
		stopCompactor()
		<-compactorDone
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		var err error
		if serveTLS {
			err = srv.ListenAndServeTLS("", "")
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	go func() {
		for {
			select {
			case <-compactCtx.Done():
				return
			case <-time.After(time.Second):
			}
			ctx, cancel := context.WithTimeout(compactCtx, 5*time.Second)
			err := store.Still(ctx)
			cancel()
			if errors.Is(err, pgstore.ErrFailedOver) {
				errCh <- fmt.Errorf("%w. Started again, it compares its shards with the database there is now", err)
				return
			}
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
	shutdownErr := srv.Shutdown(shutdownCtx)

	// Last, a compaction of whatever the delta holds, so the next start opens
	// shards rather than rebuilding from Postgres. After the listener has
	// drained; anything still assigning is excluded by the guard, not by this
	// ordering. A failure here loses nothing: the delta rebuilds from Postgres
	// above the last recorded watermark.
	stopCompactor()
	<-compactorDone
	recordCtx, recordCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer recordCancel()
	compactor.run(recordCtx, "shutdown")

	return shutdownErr
}

// liveKeyVersion is the k_index version to ask for: the one named, or the one the database
// has for the live index. Both have to agree if both are there.
func liveKeyVersion(ctx context.Context, pool *pgxpool.Pool, named uint16) (uint16, error) {
	known, err := keyversions.OfIndex(ctx, pool, "pan_index")
	if err != nil {
		return 0, err
	}
	if known == 0 {
		return named, nil
	}
	if named != 0 && int(named) != known {
		return 0, fmt.Errorf("-key-version is %d, and the live index was built with k_index v%d", named, known)
	}
	return uint16(known), nil // #nosec G115 -- recorded from a request, which has 16 bits for it
}

// hasher is the part of the HMAC client checkIndexKeys uses.
type hasher interface {
	SumBatchVersions(dstA, dstB []index.Key, pans [][]byte, keyA, keyB uint16) error
}

// checkIndexKeys refuses a k_index the index was not built with, whatever
// custody it came from: the live index's, and in a rotation the new
// generation's as well.
func checkIndexKeys(ctx context.Context, log *slog.Logger, store *pgstore.Store, h hasher, liveVersion uint16, dualTable string, dualVersion uint16) error {
	live, dual := make([]index.Key, 1), []index.Key(nil)
	if dualTable != "" {
		dual = make([]index.Key, 1)
	}
	if err := h.SumBatchVersions(live, dual, [][]byte{index.CheckPAN}, liveVersion, dualVersion); err != nil {
		return fmt.Errorf("asking the HMAC service which k_index it holds: %w", err)
	}
	for table, value := range map[string][]index.Key{"pan_index": live, dualTable: dual} {
		if value == nil {
			continue
		}
		version := liveVersion
		if table != "pan_index" {
			version = dualVersion
		}
		if err := keyversions.Compare(ctx, store.Pool(), keyversions.Index, int(version), value[0][:], true); err != nil {
			return err
		}
		did, err := store.CheckIndexKey(ctx, table, value[0])
		if err != nil {
			return err
		}
		// It is the index's key. Its number is its own from here on, before any use.
		if err := keyversions.Record(ctx, store.Pool(), keyversions.Index, int(version), value[0][:], true); err != nil {
			return err
		}
		args := []any{"kind", "k_index", "version", version, "index", table, "result", string(did)}
		if did == pgstore.IndexKeyUnknown {
			log.Warn("key check: NOT CHECKED, the index is empty and this is a standby", args...)
			continue
		}
		log.Info("key check: k_index", args...)
	}
	return nil
}

// compactor triggers shard compaction.
type compactor struct {
	shards *shard.Store
	store  *pgstore.Store
	dir    string
	after  int
	log    *slog.Logger
}

func newCompactor(shards *shard.Store, store *pgstore.Store, dir string, after int, log *slog.Logger) *compactor {
	return &compactor{shards: shards, store: store, dir: dir, after: after, log: log}
}

// watch compacts whenever the delta holds more than c.after mappings, checking
// every interval until ctx is cancelled.
func (c *compactor) watch(ctx context.Context, interval time.Duration) {
	if c.after <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if c.shards.Delta().Len() > c.after {
			c.run(ctx, "size")
		}
	}
}

// run performs one compaction and records its watermark. Errors are logged,
// not returned: a failed compaction leaves the previous generation serving
// and the delta intact, and the next trigger tries again.
func (c *compactor) run(ctx context.Context, reason string) {
	n := c.shards.Delta().Len()
	if n == 0 {
		return
	}
	// The delta is of the server this process began with. Compacted and recorded on another
	// one, its rows could not be told from that one's any more. AdvanceWatermark has the same
	// condition, for one that fails over from here on.
	if err := c.store.Still(ctx); err != nil {
		c.log.Warn("not compacted. Nothing is lost: the next start reads these mappings from the database, if it has them",
			"reason", reason, "mappings", n, "detail", err)
		return
	}
	// The database records how far a compaction went, and nobody asked for that commit. On a primary that has lost its place to
	// its standby, which it does not know, one commit is enough that it is ahead of the new one and cannot follow it again.
	// So it has the gate that a new token has.
	if err := c.store.RequireSynchronousReplication(ctx); err != nil {
		c.log.Warn("not compacted, as no standby confirms what the database would record. Nothing is lost: the next start reads these mappings from the database",
			"reason", reason, "mappings", n, "detail", err)
		return
	}
	start := time.Now()
	c.log.Info("compacting delta into shards", "reason", reason, "mappings", n, "dir", c.dir)
	// The Postgres write gets its own context: the compaction itself may
	// outlast a cancelled watch, and its watermark must still be recorded.
	w, err := c.shards.CompactAndRecord(context.WithoutCancel(ctx), c.dir, c.store)
	if errors.Is(err, shard.ErrReplaced) || errors.Is(err, shard.ErrLocked) || errors.Is(err, shard.ErrMoving) {
		c.log.Warn("not compacted: a rotation is replacing the shards, or has. Nothing is lost: "+
			"the next start reads these mappings from the database", "reason", reason, "mappings", n, "detail", err)
		return
	}
	if err != nil {
		c.log.Error("compaction failed", "reason", reason, "error", err,
			"duration", time.Since(start))
		return
	}
	c.log.Info("compaction complete",
		"reason", reason,
		"watermark", w,
		"compacted", n,
		"delta_remaining", c.shards.Delta().Len(),
		"duration", time.Since(start))
}

// clientTLS is the configuration for reaching the vault service, or nil when
// the endpoint is plaintext, which tlsconf.CheckLink allows only to a loopback
// address under -allow-loopback-http: the vault service answers with sealed
// card numbers and the tokenize service sends it the clear ones.
//
// An https endpoint with no CA is refused rather than falling back to the
// system roots: the estate's certificates are signed by the estate's own CA,
// and a system-root verification would fail later, on the first card, in a
// message about certificates rather than about configuration.
func clientTLS(endpoint, ca, cert, key string, allowLoopbackHTTP bool) (*tls.Config, error) {
	plaintext, err := tlsconf.CheckLink("-vault-endpoint", endpoint, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	if plaintext {
		if ca != "" || cert != "" || key != "" {
			return nil, fmt.Errorf("-vault-endpoint %s is plaintext, but TLS flags were given", endpoint)
		}
		return nil, nil
	}
	if ca == "" {
		return nil, fmt.Errorf("-vault-endpoint is https, so -vault-ca is required")
	}
	return tlsconf.Client(ca, cert, key)
}
