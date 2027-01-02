// Command vaultsvc runs the process that holds the DEK.
//
// Same startup order as hmacsvc, and for the same reason: memory hygiene before
// any key material exists in the process, because MCL_FUTURE covers pages
// faulted in later but a key read into a page that was already swapped out is
// on disk before anything can lock it.
//
//  1. Apply memory hygiene.
//  2. Fetch every DEK version the vault still references.
//  3. Serve.
//  4. Zeroize on the way out.
//
// Step 2 is plural. Section 10 runs two versions concurrently during an online
// re-encrypt, and section 10.1 warns that dropping a version the oldest
// retained backup still needs makes that backup genuinely unrecoverable rather
// than merely slow to recover.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/core/tlsconf"
	"github.com/xogtatech/artio-custody/keycustody"
	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
	"github.com/xogtatech/artio-custody/vaultsvc"
	"github.com/xogtatech/artio-custody/vaultsvc/revealstate"
	"github.com/xogtatech/artio-custody/vaultsvc/vaultstore"
	"github.com/xogtatech/artio-ingest/artio-obs"
	"github.com/xogtatech/artio-keyring/core/hygiene"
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
		slog.Error("vaultsvc failed", "error", err)
		os.Exit(1)
	}
}

// reportDEKChecks says what is known of each DEK, by version.
func reportDEKChecks(log *slog.Logger, checks []vaultsvc.DEKCheck) {
	for _, c := range checks {
		args := []any{"kind", string(keys.PurposeDEK), "version", c.Version, "rows_tried", c.Rows, "rows_opened", c.Opened}
		switch {
		case !c.Sampled:
			log.Warn("key check: NOT CHECKED, the rows recorded under this version could not be sampled in time; "+
				"keep any other copy of this key until a start has checked it", args...)
		case c.Rows > 0 && c.Opened == 0:
			log.Error("key check: opens NONE of the rows sampled under this version, so it is not the key that sealed them; "+
				"those cards cannot be opened. Put the right key in its place and start the service again", args...)
		case c.Opened < c.Rows:
			log.Warn("key check: opens SOME of the rows sampled under this version and not all of them; "+
				"the others are damaged or under another key of the same number: keep any other copy of this key", args...)
		case c.Rows == 0:
			log.Info("key check: no row is recorded under this version", args...)
		default:
			log.Info("key check: opens rows recorded under this version", args...)
		}
		if c.Newest && !c.NewerRuledOut {
			log.Info("the table is too large to read every row's DEK version at a start, so one newer than this was looked for and not ruled out", "version", c.Version)
		}
	}
}

func run() error {
	hangup := catchHangup()
	var (
		addr = flag.String("addr", "127.0.0.1:8443",
			"listen address; the gateway and the tokenize service are the only permitted sources")
		dsn = flag.String("dsn", os.Getenv("VAULT_DSN"),
			"Postgres DSN; one with a password is refused inline unless -allow-env-secrets: use -dsn-file")
		dsnFile = flag.String("dsn-file", os.Getenv("VAULT_DSN_FILE"),
			"file holding the Postgres DSN, owner-only; preferred to VAULT_DSN when the DSN carries a password")
		keyFile = flag.String("key-file", "",
			"development key file; prefer Vault")
		dekVersions = flag.String("dek-versions", "",
			"comma-separated DEK versions to load for decryption, e.g. 1,2; the newest is loaded as well. "+
				"Defaults to every one in a -key-set, and to the newest alone otherwise")
		currentDEK = flag.Int("current-dek", 0,
			"DEK version new writes use; defaults to the newest of -dek-versions, "+
				"and with a -key-set and no versions named to the newest that was used before")
		principalsFile = flag.String("principals", "",
			"JSON file mapping credential to principal")
		devUnprotected = flag.Bool("dev-allow-unprotected-memory", false,
			"start even where mlockall and prctl are unavailable — macOS only, never in production")
		devInsecureKeyPerms = flag.Bool("dev-allow-insecure-key-permissions", false,
			"accept a group or world readable key file — CI only")
		vaultAddr = flag.String("vault-addr", os.Getenv("VAULT_ADDR"),
			"HashiCorp Vault address; selects Vault over the development key file")
		vaultMount = flag.String("vault-mount", envOr("VAULT_MOUNT", "secret"),
			"KV v2 mount point")
		vaultPrefix = flag.String("vault-prefix", envOr("VAULT_PREFIX", "tokenization"),
			"path under the mount holding this platform's keys")
		vaultRoleID = flag.String("vault-role-id", os.Getenv("VAULT_ROLE_ID"),
			"AppRole role_id")
		vaultSecretID = flag.String("vault-secret-id", os.Getenv("VAULT_SECRET_ID"),
			"AppRole secret_id, inline; refused unless -allow-env-secrets: use -vault-secret-id-file")
		vaultSecretIDFile = flag.String("vault-secret-id-file", os.Getenv("VAULT_SECRET_ID_FILE"),
			"file holding the AppRole secret_id")
		vaultToken = flag.String("vault-token", os.Getenv("VAULT_TOKEN"),
			"static Vault token, inline; development and break-glass only, refused unless -allow-env-secrets: use -vault-token-file")
		vaultTokenFile = flag.String("vault-token-file", os.Getenv("VAULT_TOKEN_FILE"),
			"file holding a static Vault token, owner-only; preferred to -vault-token")
		requireSecretFiles = flag.Bool(keys.RequireSecretFilesFlag, false,
			keys.RequireSecretFilesUsage)
		allowEnvSecrets = flag.Bool(keys.AllowEnvSecretsFlag, false,
			keys.AllowEnvSecretsUsage)
		vaultCACert = flag.String("vault-ca-cert", os.Getenv("VAULT_CACERT"),
			"CA bundle that signed Vault's certificate; chain and host name are always verified")
		allowLoopbackHTTP = flag.Bool(tlsconf.AllowLoopbackHTTPFlag, false, tlsconf.AllowLoopbackHTTPUsage)
		certFile          = flag.String("tls-cert", "",
			"server certificate. Required unless -dev-allow-plaintext: this service "+
				"answers with sealed card numbers and holds the DEK that opens them")
		tlsKeyFile = flag.String("tls-key", "", "server private key for -tls-cert")
		clientCA   = flag.String("client-ca", "",
			"CA that signs client certificates; set, a caller must present one. The "+
				"principal credential says which service is calling, this says it is "+
				"a service of this estate")
		devAllowPlaintext = flag.Bool("dev-allow-plaintext", false,
			"serve HTTP without TLS, for the single-host test environment only")
		logLevel  = flag.String("log-level", "", "debug, info, warn or error (default info, or LOG_LEVEL)")
		logFormat = flag.String("log-format", "", "json or text (default json, or LOG_FORMAT)")
		adminAddr = flag.String("admin-addr", "",
			"listener for /metrics, /live and /ready; empty disables it (or ADMIN_ADDR)")

		rotateDEK = flag.Bool("rotate-dek", false,
			"re-encrypt the vault under the current DEK (-current-dek, or the newest loaded), "+
				"verify a sample, report what remains under older versions, and exit instead of serving")
		rotateFrom = flag.Int("rotate-from", 0,
			"with -rotate-dek: the DEK version to move away from; 0 means every loaded version that is not the current one")
		rotateOperator = flag.String("rotate-operator", "",
			"with -rotate-dek: who is running the rotation, recorded in the audit trail; required")
		rotateWorkers = flag.Int("rotate-workers", 0,
			"with -rotate-dek: parallel ranges of the token space; defaults to GOMAXPROCS")
		rotateBatch = flag.Int("rotate-batch", 5000,
			"with -rotate-dek: rows read and rewritten at once")
		rotateVerify = flag.Int("rotate-verify", 1000,
			"with -rotate-dek: rows under the current DEK to open after the pass")
	)
	allowUnreplicated := flag.Bool("dev-allow-unreplicated", false,
		"with -rotate-dek: rewrite rows without a confirmed synchronous standby — development and tests only")
	custody := keycustody.Register(flag.CommandLine, keys.PurposeDEK)
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("tok-vaultsvc", version)
		return nil
	}
	// Refused before anything is opened: Vault's certificate is always verified.
	if err := keys.CheckVaultSkipVerifyEnv(); err != nil {
		return err
	}
	loopbackHTTP, err := tlsconf.LoopbackHTTPAllowed(*allowLoopbackHTTP)
	if err != nil {
		return err
	}

	rt := obs.NewRuntime(obs.RuntimeConfig{
		Service: "vaultsvc", LogLevel: *logLevel, LogFormat: *logFormat, AdminAddr: *adminAddr,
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

	// 1. Hygiene first.
	report, err := hygiene.MustApply(*devUnprotected)
	if err != nil {
		return err
	}
	log.Info("memory hygiene", "report", report.String())
	// A locked heap can only grow, so it is capped and paced here — see hygiene.HeapPolicy.
	log.Info("heap policy", "report", hygiene.ApplyHeapPolicy(report.Locked()).String())
	if !report.Supported {
		log.Warn("running without memory protections — development only, " +
			"the DEK is readable from this process")
	}

	// 2. Fetch the DEKs. The ring permits only PurposeDEK, so this process has
	//    no code path by which it could obtain k_index.
	strict, err := keys.SecretFilesRequired(*requireSecretFiles, *allowEnvSecrets)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), keycustody.StartTimeout+15*time.Second)
	defer cancel()

	// The database first: it says which vault a wrapped key has to be for.
	dbDSN, warn, err := keys.ResolveDSN(keys.VaultDSNSource, *dsn, *dsnFile, strict)
	if err != nil {
		return err
	}
	if warn != "" {
		log.Warn(warn, "env", keys.VaultDSNSource.Env)
	}
	keys.UnsetSecretEnv("VAULT_DSN")
	if dbDSN == "" {
		return errors.New("no database configured: set VAULT_DSN_FILE (or VAULT_DSN, or pass -dsn-file)")
	}
	db, err := openDatabase(ctx, dbDSN)
	if err != nil {
		return fmt.Errorf("connecting to Postgres: %w", err)
	}
	pool := db.pool
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("pinging Postgres: %w", err)
	}

	vaultID := ""
	if custody.Enabled() {
		if vaultID, err = vaultstore.VaultID(ctx, pool); err != nil {
			return err
		}
	}
	provider, closeCustody, err := custody.Open(ctx, vaultID, keys.ProviderConfig{
		VaultAddress:              *vaultAddr,
		VaultMount:                *vaultMount,
		VaultPrefix:               *vaultPrefix,
		RoleID:                    *vaultRoleID,
		SecretID:                  *vaultSecretID,
		SecretIDFile:              *vaultSecretIDFile,
		Token:                     *vaultToken,
		TokenFile:                 *vaultTokenFile,
		VaultCACertFile:           *vaultCACert,
		AllowLoopbackHTTP:         loopbackHTTP,
		KeyFile:                   *keyFile,
		AllowInsecureKeyFilePerms: *devInsecureKeyPerms,
		RequireSecretFiles:        strict,
		Logger:                    log,
	})
	if err != nil {
		return err
	}
	defer closeCustody()
	// Read; nothing this process starts needs to inherit them.
	keys.UnsetSecretEnv("VAULT_TOKEN", "VAULT_SECRET_ID")
	ring, err := keys.NewRing(keys.PurposeDEK, report.Supported)
	if err != nil {
		return err
	}

	newestVersion, newestMaterial, err := provider.Fetch(ctx, keys.PurposeDEK)
	if err != nil {
		return fmt.Errorf("fetching DEK: %w", err)
	}
	newest, err := ring.Load(keys.PurposeDEK, newestVersion, newestMaterial)
	if err != nil {
		return fmt.Errorf("loading DEK v%d: %w", newestVersion, err)
	}

	keyset, err := vaultsvc.NewKeyset(newest)
	if err != nil {
		newest.Destroy()
		return err
	}
	// 4, declared before anything can fail below.
	defer func() {
		if err := keyset.Destroy(); err != nil {
			log.Error("zeroizing DEKs", "error", err)
			return
		}
		log.Info("DEKs zeroized")
	}()

	versions := parseVersions(*dekVersions)
	named := len(versions) > 0 || !custody.Enabled()
	if !named {
		if versions, err = keycustody.Versions(ctx, provider, keys.PurposeDEK); err != nil {
			return err
		}
	}
	for _, v := range versions {
		if v == newestVersion {
			continue
		}
		material, err := provider.FetchVersion(ctx, keys.PurposeDEK, v)
		if err != nil {
			return fmt.Errorf("fetching DEK v%d: %w", v, err)
		}
		k, err := ring.Load(keys.PurposeDEK, v, material)
		if err != nil {
			return fmt.Errorf("loading DEK v%d: %w", v, err)
		}
		if err := keyset.Add(k); err != nil {
			return err
		}
	}
	if *currentDEK != 0 {
		if err := keyset.SetCurrent(*currentDEK); err != nil {
			return err
		}
	}
	closeCustody() // nothing below asks for a key

	store, err := vaultstore.New(pool, "vault")
	if err != nil {
		return err
	}
	vault, err := vaultsvc.New(store, keyset,
		vaultsvc.NewMetricsAuditor(vaultsvc.NewSlogAuditor(log), rt.Metrics), log)
	if err != nil {
		return err
	}

	if err := vault.CompareDEKs(ctx); err != nil {
		return err
	}
	if !named && *currentDEK == 0 {
		if err := vault.UseNewestUsed(ctx); err != nil {
			return err
		}
	}
	log.Info("DEKs loaded",
		"versions", keyset.Versions(),
		"current", keyset.Current(),
		"locked", newest.Locked())
	if err := vault.MissingDEKs(ctx, !named); err != nil {
		if !named {
			return fmt.Errorf("%w. Put the key set back that has it (an earlier one stays in the key directory until `tok-keys set tidy` "+
				"finds it is not needed), or name the versions to start without it with -dek-versions", err)
		}
		log.Error("some cards cannot be opened", "error", err.Error())
	}

	// Under every custody: a wrong key is as wrong in Vault's KV as in a file.
	checks, err := vault.CheckDEKs(ctx)
	reportDEKChecks(log, checks)
	if err != nil {
		return err
	}
	if err := vault.RecordDEKs(ctx); err != nil {
		return err
	}

	if *rotateDEK {
		gate, err := pgstore.New(pool, pgstore.Config{Partitions: 1})
		if err != nil {
			return err
		}
		if *allowUnreplicated {
			log.Warn("replication gate disabled — a failover can bring rows back under the DEK this moves away from")
			gate = gate.AllowUnreplicated()
		}
		// Not under the deadline of the start: this takes as long as the vault is large.
		return rotate(context.Background(), log, vault, keyset, rotateRun{
			settled: gate.RequireSynchronousReplication,
			from:    *rotateFrom, operator: *rotateOperator,
			workers: *rotateWorkers, batch: *rotateBatch, verify: *rotateVerify,
		})
	}

	serving, stopServing := context.WithCancel(context.Background())
	defer stopServing()
	db.followOnHangup(serving, hangup, log, func(ctx context.Context) error {
		return errors.Join(vault.CompareDEKs(ctx), vault.MissingDEKs(ctx, false))
	}, func() (string, error) {
		if *dsnFile == "" {
			return "", errors.New("the DSN did not come from a file (-dsn-file), and only a file can be read again")
		}
		b, err := keys.ReadSecretFile(*dsnFile)
		defer clear(b)
		return string(b), err
	})

	auth, err := loadPrincipals(*principalsFile)
	if err != nil {
		return err
	}
	handler, err := vaultsvc.NewHandler(vault, auth, log)
	if err != nil {
		return err
	}
	handler.Observe(rt.Options())
	// The gateway's reveal grant counters live in this database, so its
	// replicas share one set and a restart keeps them. A schema without the
	// tables is refused here rather than at the first reveal.
	revealState, err := revealstate.New(pool)
	if err != nil {
		return err
	}
	if err := revealState.Ping(ctx); err != nil {
		return err
	}
	handler.SetRevealState(revealState)
	// Export approvals are records approvers make with their own
	// credentials, in this database, used up by the export that names them.
	approvals, err := vaultsvc.NewApprovalStore(pool)
	if err != nil {
		return err
	}
	if err := approvals.Ping(ctx); err != nil {
		return err
	}
	handler.SetExportApprovals(approvals)

	// Readiness: the database must answer, and a DEK must be loaded. The
	// report names components, not versions — which DEK generations are
	// held is still not something to say on an unauthenticated path.
	rt.Ready.Add("database", func(ctx context.Context) error { return pool.Ping(ctx) })
	rt.Ready.Add("dek", func(ctx context.Context) error {
		if len(keyset.Versions()) == 0 {
			return errors.New("no DEK loaded")
		}
		return vault.MaySeal(ctx)
	})
	if err := rt.ServeAdmin(); err != nil {
		return fmt.Errorf("admin listener: %w", err)
	}

	// 3. Serve.
	serveTLS := *certFile != "" || *tlsKeyFile != ""
	if !serveTLS && !*devAllowPlaintext {
		return fmt.Errorf("refusing to serve sealed card numbers over plaintext: " +
			"pass -tls-cert and -tls-key, or -dev-allow-plaintext on a single-host test environment")
	}
	srv := vaultsvc.Server(*addr, handler)
	if serveTLS {
		cfg, err := tlsconf.Server(*certFile, *tlsKeyFile, *clientCA)
		if err != nil {
			return err
		}
		srv.TLSConfig = cfg
	}
	log.Info("vault service listening", "addr", *addr, "tls", serveTLS, "client_certificates", *clientCA != "")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		var err error
		if serveTLS {
			// The pair is already loaded into TLSConfig, so the arguments here
			// are empty: tlsconf.Server fails at startup rather than at the
			// first connection.
			err = srv.ListenAndServeTLS("", "")
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case sig := <-stop:
		log.Info("shutting down", "signal", sig.String())
	case err := <-errCh:
		return err
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

type rotateRun struct {
	from, workers, batch, verify int
	operator                     string
	settled                      func(context.Context) error
}

// rotate is -rotate-dek: section 10's online re-encrypt, run once by an
// operator on the node that already holds the DEK, then exit.
//
// The service keeps serving while this runs, from its own process with the
// same DEK versions loaded and the new one current, so new card numbers are
// already sealed under it and this pass moves only the old rows. It never
// holds k_index: the ring above admits only PurposeDEK.
//
// It succeeds only when nothing is left under the version it moved away from
// and a sample under the new one opens. Until then the old DEK must stay
// loaded; after it, the old DEK still has to outlive the oldest backup that
// holds rows sealed under it (section 10.1).
func rotate(ctx context.Context, log *slog.Logger, vault *vaultsvc.Vault, keyset *vaultsvc.Keyset, r rotateRun) error {
	if strings.TrimSpace(r.operator) == "" {
		return errors.New("-rotate-dek needs -rotate-operator: who is running it goes on the audit trail")
	}
	to := keyset.Current()
	if len(keyset.Versions()) < 2 {
		return fmt.Errorf("-rotate-dek needs the old and the new DEK loaded (for example -dek-versions 1,2); only v%d is", to)
	}
	if r.from == to {
		return fmt.Errorf("-rotate-from %d is the current DEK; rotation moves rows to it, not from it", r.from)
	}
	principal := "operator:" + r.operator
	log.Info("DEK rotation", "to", to, "from", r.from, "loaded", keyset.Versions(), "operator", r.operator)

	stats, err := vault.Rotate(ctx, principal, vaultsvc.RotateOptions{
		From: r.from, To: to, BatchSize: r.batch, Workers: r.workers, Settled: r.settled,
	})
	if err != nil {
		return fmt.Errorf("re-encrypting under DEK v%d: %w (safe to run again: it resumes)", to, err)
	}
	checked, err := vault.VerifyVersion(ctx, principal, to, r.verify)
	if err != nil {
		return err
	}

	left := int64(0)
	for v, n := range stats.Remaining {
		if r.from == 0 || v == r.from {
			left += n
		}
	}
	fmt.Printf("DEK rotation to v%d: %d rows re-encrypted in %s; %d sampled under v%d opened\n",
		to, stats.Rewritten, stats.Duration.Round(time.Millisecond), checked, to)
	for _, v := range slices.Sorted(maps.Keys(stats.Remaining)) {
		fmt.Printf("  still under v%d: %d rows\n", v, stats.Remaining[v])
	}
	if left > 0 {
		return fmt.Errorf("%d rows are still under the version being retired; run -rotate-dek again", left)
	}
	fmt.Println("  nothing left under the old version: it can be unloaded once no retained backup needs it")
	return nil
}

// loadPrincipals reads the credential table.
//
// A file rather than flags, because a credential on a command line is visible
// in the process table to anything on the host — which, for the process holding
// the DEK, is the entire point of not doing it.
func loadPrincipals(path string) (vaultsvc.Authorizer, error) {
	if path == "" {
		return nil, errors.New("no principals configured: pass -principals")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("reading principals: %w", err)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 {
		return nil, fmt.Errorf("principals file %s is mode %#o; it holds credentials "+
			"and must not be group or world readable", path, mode)
	}

	raw, err := os.ReadFile(path) // #nosec G304 -- -principals, the operator's principal table; the mode check above refuses a group- or world-readable file
	if err != nil {
		return nil, fmt.Errorf("reading principals: %w", err)
	}
	defer clear(raw)

	// Strict: a misspelt key is an error naming it, never a field silently
	// left at its zero value.
	var table map[string]vaultsvc.Principal
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&table); err != nil {
		return nil, fmt.Errorf("parsing principals: %w", err)
	}
	if dec.More() {
		return nil, errors.New("parsing principals: trailing data after the JSON document")
	}
	return vaultsvc.NewStaticAuthorizer(table)
}

func parseVersions(s string) []int {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if v, err := strconv.Atoi(part); err == nil && v > 0 {
			out = append(out, v)
		}
	}
	return out
}

// envOr returns the environment value or a default.
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
