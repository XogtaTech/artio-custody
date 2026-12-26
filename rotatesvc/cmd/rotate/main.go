// Command rotate runs the k_index recompute from section 10.1.
//
// It is a short-lived operator tool, not a service, and it is deliberately
// split into the phases the runbook names. Each subcommand is one step an
// operator performs and can stop after:
//
//	watermark  A1  record max(token_id) before the bulk build
//	build      A3-A5  the crypto pass and the v2 load, online, rollback-able
//	verify     B3  the gate — counts, checksums, sampled round-trip
//	swap       B4  promote v2 shards, then rename the tables
//	smoke      B5  confirm the live generation answers under k2
//	rollback   abort — put v1 back, with the cards first seen since the swap
//	drop-v1    C4  release the retired generation
//	prove          compare the k_index of the running hmacsvc with cards, and record it
//
// # This process holds both keys
//
// Section 10 is explicit that the recompute "needs decrypt-DEK and k_index
// simultaneously — exactly the combination the capability split in section 4
// exists to prevent, running over every card you hold."
//
// So: run it on the crypto node that already holds the DEK, run it for as short
// a time as the job takes, and do not leave it running. The controls that
// substitute for an enclave are streaming one row at a time, zeroizing between
// rows, and never staging plaintext to disk — all of which the library does.
// The one thing only the operator can do is not run this on a general-purpose
// host.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/hmacwire"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/core/shard"
	"github.com/xogtatech/artio-custody/core/tlsconf"
	"github.com/xogtatech/artio-custody/keycustody"
	"github.com/xogtatech/artio-custody/rotatesvc"
	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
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
		slog.Error("rotation failed", "error", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: rotate <phase> [flags]

phases:
  watermark   A1  record max(token_id) before the bulk build
  build       A3  crypto pass and v2 load — online, fully rollback-able
  verify      B3  the gate: counts, checksums, sampled round-trip
  swap        B4  promote v2 shards, then rename the tables
  smoke       B5  confirm the live generation answers under k2
  rollback        abort a swap and put v1 back
  drop-v1     C4  drop the retired generation
  abandon         give up a rotation before its swap: drop the next generation
  prove           compare the k_index of the running hmacsvc with cards, and record it
                  for an index that has none (-hmac-socket); it holds the DEK alone

Run with -h after a phase for its flags.
`)
}

func run() error {
	if len(os.Args) < 2 {
		usage()
		return errors.New("no phase given")
	}
	phase := os.Args[1]
	if phase == "-h" || phase == "--help" || phase == "help" {
		usage()
		return nil
	}
	if phase == "-version" || phase == "--version" {
		fmt.Println("tok-rotate", version)
		return nil
	}

	fs := flag.NewFlagSet("rotate "+phase, flag.ExitOnError)
	var (
		dsn        = fs.String("dsn", os.Getenv("ROTATE_DSN"), "Postgres DSN; one with a password is refused inline unless -allow-env-secrets: use -dsn-file")
		dsnFile    = fs.String("dsn-file", os.Getenv("ROTATE_DSN_FILE"), "file holding the Postgres DSN, owner-only; preferred to ROTATE_DSN when the DSN carries a password")
		keyFile    = fs.String("key-file", "", "development key file holding the DEK and k2; prefer Vault")
		v1Table    = fs.String("v1-table", "pan_index", "the live generation")
		v2Table    = fs.String("v2-table", "pan_index_v2", "the generation being built")
		vaultTable = fs.String("vault-table", "vault", "table holding pan_ct")
		partitions = fs.Int("partitions", 64, "partition count; must match both generations")
		workers    = fs.Int("workers", 0, "crypto pass parallelism; defaults to GOMAXPROCS")
		batchSize  = fs.Int("batch-size", 5000, "rows per read and write")
		shardDir   = fs.String("shard-dir", "", "where to emit the v2 shard generation")

		k2Version = fs.Int("k2-version", 0, "k_index version to build under; required")
		k1Version = fs.Int("k1-version", 0,
			"with rollback: the retired k_index version, to take back under it the cards first seen since the swap; "+
				"with prove: the live index's, if the hmacsvc has more than one")
		dekVersions = fs.String("dek-versions", "", "comma-separated DEK versions to load for decryption")

		watermark  = fs.Int64("watermark", 0, "token_id boundary from phase A1")
		sampleSize = fs.Int("sample", 1000, "sampled round-trips in the verify gate")
		proveAll   = fs.Bool("all", false, "with prove: compare every card and not a sample; as long as a build")
		list       = fs.Bool("misplaced", false, "with prove -all: print a line for each row that another k_index wrote, with the "+
			"row that has the same card under this one, if there is one")
		hmacSocket = fs.String("hmac-socket", "", "with prove: the socket of the hmacsvc whose k_index is to be proved")

		lockTimeout = fs.Duration("lock-timeout", 2*time.Second,
			"per-attempt lock timeout for the rename; short by design")
		retryFor = fs.Duration("retry-for", 5*time.Minute,
			"how long to retry the rename before aborting")

		devUnprotected = fs.Bool("dev-allow-unprotected-memory", false,
			"run where mlockall and prctl are unavailable — never in production")
		devInsecureKeyPerms = fs.Bool("dev-allow-insecure-key-permissions", false,
			"accept a group or world readable key file — CI only")
		vaultAddr = fs.String("vault-addr", os.Getenv("VAULT_ADDR"),
			"HashiCorp Vault address; selects Vault over the development key file")
		vaultMount = fs.String("vault-mount", envOr("VAULT_MOUNT", "secret"),
			"KV v2 mount point")
		vaultPrefix = fs.String("vault-prefix", envOr("VAULT_PREFIX", "tokenization"),
			"path under the mount holding this platform's keys")
		vaultRoleID = fs.String("vault-role-id", os.Getenv("VAULT_ROLE_ID"),
			"AppRole role_id")
		vaultSecretID = fs.String("vault-secret-id", os.Getenv("VAULT_SECRET_ID"),
			"AppRole secret_id, inline; refused unless -allow-env-secrets: use -vault-secret-id-file")
		vaultSecretIDFile = fs.String("vault-secret-id-file", os.Getenv("VAULT_SECRET_ID_FILE"),
			"file holding the AppRole secret_id")
		vaultToken = fs.String("vault-token", os.Getenv("VAULT_TOKEN"),
			"static Vault token, inline; development and break-glass only, refused unless -allow-env-secrets: use -vault-token-file")
		vaultTokenFile = fs.String("vault-token-file", os.Getenv("VAULT_TOKEN_FILE"),
			"file holding a static Vault token, owner-only; preferred to -vault-token")
		requireSecretFiles = fs.Bool(keys.RequireSecretFilesFlag, false,
			keys.RequireSecretFilesUsage)
		allowEnvSecrets = fs.Bool(keys.AllowEnvSecretsFlag, false,
			keys.AllowEnvSecretsUsage)
		vaultCACert = fs.String("vault-ca-cert", os.Getenv("VAULT_CACERT"),
			"CA bundle that signed Vault's certificate; chain and host name are always verified")
		allowLoopbackHTTP = fs.Bool(tlsconf.AllowLoopbackHTTPFlag, false, tlsconf.AllowLoopbackHTTPUsage)
		yes               = fs.Bool("yes", false, "skip the confirmation prompt for destructive phases")
	)
	allowUnreplicated := fs.Bool("dev-allow-unreplicated", false,
		"change the index without a confirmed synchronous standby — development and tests only")
	purposes := []keys.Purpose{keys.PurposeIndex, keys.PurposeDEK}
	if phase == "prove" { // it asks hmacsvc for what k_index makes of a card, and never has it
		purposes = []keys.Purpose{keys.PurposeDEK}
	}
	custody := keycustody.Register(fs, purposes...)
	fs.Parse(os.Args[2:])
	// Refused before anything is opened: Vault's certificate is always verified.
	if err := keys.CheckVaultSkipVerifyEnv(); err != nil {
		return err
	}
	loopbackHTTP, err := tlsconf.LoopbackHTTPAllowed(*allowLoopbackHTTP)
	if err != nil {
		return err
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)
	// Before any connection: a malformed HTTPS_PROXY is refused, and the
	// startup log records the proxy in use (redacted) or proxy=null.
	if _, err := netproxy.Startup(log); err != nil {
		return err
	}

	strict, err := keys.SecretFilesRequired(*requireSecretFiles, *allowEnvSecrets)
	if err != nil {
		return err
	}
	dbDSN, warn, err := keys.ResolveDSN(keys.RotateDSNSource, *dsn, *dsnFile, strict)
	if err != nil {
		return err
	}
	if warn != "" {
		log.Warn(warn, "env", keys.RotateDSNSource.Env)
	}
	keys.UnsetSecretEnv("ROTATE_DSN")
	if dbDSN == "" {
		return errors.New("no database configured: set ROTATE_DSN_FILE (or ROTATE_DSN, or pass -dsn-file)")
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbDSN)
	if err != nil {
		return fmt.Errorf("connecting to Postgres: %w", err)
	}
	defer pool.Close()

	gate, err := pgstore.New(pool, pgstore.Config{Partitions: *partitions})
	if err != nil {
		return err
	}
	if *allowUnreplicated {
		log.Warn("replication gate disabled — a failover can undo any step of this rotation")
		gate = gate.AllowUnreplicated()
	}
	cfg := rotatesvc.Config{
		Settled: gate.RequireSynchronousReplication,
		V1Table: *v1Table, V2Table: *v2Table, VaultTable: *vaultTable,
		Partitions: *partitions, Workers: *workers, BatchSize: *batchSize,
		ShardDir: *shardDir, Logger: log,
		LockTimeout: *lockTimeout, RetryFor: *retryFor,
	}

	// Opened once, and everything is done through that. A build makes it, and opens it for itself.
	var shards *shard.Dir
	if *shardDir != "" && slices.Contains([]string{"abandon", "swap", "rollback", "drop-v1"}, phase) {
		if shards, err = shard.OpenDir(*shardDir); err != nil {
			return err
		}
		defer func() { _ = shards.Close() }()
	}

	// Phases that need no keys are handled before any key is fetched. The
	// window in which this process holds both should be as narrow as possible.
	switch phase {
	case "watermark", "verify-checksums":
		r, err := rotatesvc.New(cfg, pool, mustDummyKeyset(), mustDummyK2())
		if err != nil {
			return err
		}
		defer r.Destroy()
		w, err := r.Watermark(ctx)
		if err != nil {
			return err
		}
		fmt.Println(w)
		log.Info("A1: watermark recorded — everything above this must be covered "+
			"by dual-write until the final catch-up", "watermark", w)
		return nil
	case "abandon":
		r, err := rotatesvc.New(cfg, pool, mustDummyKeyset(), mustDummyK2())
		if err != nil {
			return err
		}
		defer r.Destroy()
		if err := r.CanAbandon(ctx); err != nil {
			return err
		}
		if err := cfg.Settled(ctx); err != nil {
			return err
		}
		if !*yes && !confirm("drop the next generation, "+*v2Table) {
			return errors.New("aborted")
		}
		// The shards first: without them a swap is refused, and this can be run again.
		if *shardDir != "" {
			release, err := shards.LockGeneration()
			if err != nil {
				return err
			}
			defer release()
			if err := shards.CheckSettled(); err != nil {
				return fmt.Errorf("nothing has been dropped: %w", err)
			}
			if err := rotatesvc.DropNextShards(shards, *partitions); err != nil {
				return err
			}
		}
		return r.Abandon(ctx, *lockTimeout)
	}

	// Everything below needs real keys.
	if *k2Version == 0 && phase != "prove" {
		return errors.New("-k2-version is required: the new k_index generation")
	}

	report, err := hygiene.MustApply(*devUnprotected)
	if err != nil {
		return err
	}
	log.Info("memory hygiene", "report", report.String())
	// A locked heap can only grow, so it is capped and paced here — see hygiene.HeapPolicy.
	log.Info("heap policy", "report", hygiene.ApplyHeapPolicy(report.Locked()).String())
	if !report.Supported {
		log.Warn("running without memory protections — this process holds BOTH " +
			"k_index and the DEK, which is the combination the design exists to prevent")
	}

	vaultID := ""
	if custody.Enabled() {
		if vaultID, err = rotatesvc.VaultID(ctx, pool); err != nil {
			return err
		}
	}
	keysCtx, cancelKeys := context.WithTimeout(ctx, keycustody.StartTimeout)
	defer cancelKeys()
	provider, closeCustody, err := custody.Open(keysCtx, vaultID, keys.ProviderConfig{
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

	dekRing, err := keys.NewRing(keys.PurposeDEK, report.Supported)
	if err != nil {
		return err
	}
	var dekKeys []*keys.Key
	versions := parseVersions(*dekVersions)
	if len(versions) == 0 {
		// Every one in a key set: a row can be under any of them.
		if versions, err = keycustody.Versions(keysCtx, provider, keys.PurposeDEK); err != nil {
			return err
		}
	}
	if len(versions) == 0 {
		v, material, err := provider.Fetch(keysCtx, keys.PurposeDEK)
		if err != nil {
			return fmt.Errorf("fetching DEK: %w", err)
		}
		k, err := dekRing.Load(keys.PurposeDEK, v, material)
		if err != nil {
			return err
		}
		dekKeys = append(dekKeys, k)
	}
	for _, v := range versions {
		material, err := provider.FetchVersion(keysCtx, keys.PurposeDEK, v)
		if err != nil {
			return fmt.Errorf("fetching DEK v%d: %w", v, err)
		}
		k, err := dekRing.Load(keys.PurposeDEK, v, material)
		if err != nil {
			return err
		}
		dekKeys = append(dekKeys, k)
	}
	keyset, err := rotatesvc.NewKeyset(dekKeys...)
	if err != nil {
		return err
	}

	if phase == "prove" {
		closeCustody()
		return prove(ctx, log, cfg, pool, keyset, *hmacSocket, *k1Version, *k2Version, *sampleSize, *proveAll, *list)
	}

	indexRing, err := keys.NewRing(keys.PurposeIndex, report.Supported)
	if err != nil {
		return err
	}
	k2Material, err := provider.FetchVersion(keysCtx, keys.PurposeIndex, *k2Version)
	if err != nil {
		return fmt.Errorf("fetching k_index v%d: %w", *k2Version, err)
	}
	k2, err := indexRing.Load(keys.PurposeIndex, *k2Version, k2Material)
	if err != nil {
		return err
	}

	// For a rollback alone, and only when there is something to take back.
	var k1 *keys.Key
	if phase == "rollback" && *k1Version != 0 {
		material, err := provider.FetchVersion(keysCtx, keys.PurposeIndex, *k1Version)
		if err != nil {
			return fmt.Errorf("fetching k_index v%d: %w", *k1Version, err)
		}
		if k1, err = indexRing.Load(keys.PurposeIndex, *k1Version, material); err != nil {
			return err
		}
		defer k1.Destroy()
	}

	closeCustody() // nothing below asks for a key

	r, err := rotatesvc.New(cfg, pool, keyset, k2)
	if err != nil {
		return err
	}
	// The key window: both keys are gone the moment this returns.
	defer func() {
		if err := r.Destroy(); err != nil {
			log.Error("zeroizing keys", "error", err)
			return
		}
		log.Info("k_index and DEK zeroized")
	}()

	// both moves the shards and then the tables. Until both have moved, or neither has,
	// nobody may open the shard directory: a tokenize service that started in between
	// would pair one generation's shards with the other's table.
	//
	// Which generation is live is asked once nobody else can change it. A swap or a
	// rollback that was killed has moved shards and not tables; the same command
	// finishes it, and the other undoes it.
	both := func(toSwapped bool, move, back func(*shard.Dir, int, bool) error, change func() error) error {
		tables := func() error {
			swapped, err := r.Swapped(ctx)
			if err != nil {
				return err
			}
			if swapped == toSwapped {
				log.Info("the tables were moved already; the shards are now with them")
				return nil
			}
			return change()
		}
		if err := cfg.Settled(ctx); err != nil {
			return fmt.Errorf("nothing has been changed: %w", err)
		}
		if *shardDir == "" {
			return tables()
		}
		release, err := shards.LockGeneration()
		if err != nil {
			return err
		}
		defer release()
		// Shards first: an atomic swap of which files are mmap'd, no database lock, and
		// the cheaper half to reverse.
		swapped, err := r.Swapped(ctx)
		if err != nil {
			return err
		}
		if err := move(shards, *partitions, swapped == toSwapped); err != nil {
			return err
		}
		log.Info("shards moved")
		if err := tables(); err != nil {
			// It can have been done all the same: a connection lost at the commit says
			// nothing. Not knowing, the shards stay, and no service starts on them.
			swapped, serr := r.Swapped(context.WithoutCancel(ctx))
			if serr != nil {
				return errors.Join(err, serr, shard.ErrMoving)
			}
			if swapped == toSwapped {
				log.Warn("the tables were moved, although their transaction ended with an error", "error", err)
				return shards.Settled()
			}
			log.Warn("moving the shards back, as the tables stay")
			if berr := back(shards, *partitions, false); berr != nil {
				return errors.Join(err, berr)
			}
			return errors.Join(err, shards.Settled())
		}
		return shards.Settled()
	}
	switch phase {
	case "build":
		w := *watermark
		if w == 0 {
			if w, err = r.Watermark(ctx); err != nil {
				return err
			}
			log.Warn("no -watermark given; using the current max(token_id). "+
				"In a live rotation this must be the value recorded at A1, before "+
				"dual-write was enabled", "watermark", w)
		}
		stats, err := r.Build(ctx, w)
		if err != nil {
			return err
		}
		log.Info("A5 complete", "rows", stats.Rows, "duration", stats.Duration,
			"shards", stats.ShardsPath)
		return nil

	case "verify":
		rep, err := r.Verify(ctx, *sampleSize)
		if err != nil {
			return err
		}
		fmt.Printf("v1 %s\nv2 %s\nsampled round-trips: %d\nVERIFIED\n",
			rep.V1, rep.V2, rep.Sampled)
		return nil

	case "swap":
		swapped, err := r.Swapped(ctx)
		if err != nil {
			return err
		}
		if retired, _, err := r.Tables(ctx); err != nil {
			return err
		} else if swapped && !retired && (*shardDir == "" || shards.CheckSettled() == nil) {
			return fmt.Errorf("there is no next index %s to swap to; nothing has been changed", *v2Table)
		}
		if swapped {
			// No gate: there is nothing left to compare. Its shards may have to follow.
			return both(true, rotatesvc.PromoteShards, rotatesvc.RollbackShards, nil)
		}
		// The gate again, immediately before the swap. Section 10.1's abort
		// criteria are all "abort before swap", so re-running the check here
		// costs seconds and removes the chance of swapping on a stale verdict.
		if _, err := r.Verify(ctx, *sampleSize); err != nil {
			return fmt.Errorf("refusing to swap: %w", err)
		}
		if !*yes && !confirm("swap the live generation to v2") {
			return errors.New("aborted")
		}
		if err := both(true, rotatesvc.PromoteShards, rotatesvc.RollbackShards, func() error {
			return r.Swap(ctx, *lockTimeout, *retryFor)
		}); err != nil {
			return err
		}
		log.Info("B4 complete — resume writes under k2 only")
		return nil

	case "smoke":
		if err := r.SmokeTest(ctx, *sampleSize); err != nil {
			return err
		}
		fmt.Println("SMOKE TEST PASSED")
		return nil

	case "rollback":
		if !*yes && !confirm("roll back to v1") {
			return errors.New("aborted")
		}
		swapped, err := r.Swapped(ctx)
		if err != nil {
			return err
		}
		if retired, _, err := r.Tables(ctx); err != nil {
			return err
		} else if swapped && !retired {
			return errors.New("there is no retired index to go back to: the tables were never swapped, or drop-v1 has dropped it. Nothing has been changed")
		}
		var given int64
		if swapped { // or else it is a swap that was killed before its tables moved
			if given, err = r.GivenSinceSwap(ctx); err != nil {
				return err
			}
		}
		if given > 0 && k1 == nil {
			return fmt.Errorf("%d cards were first seen since the swap, and their tokens have to go back with them: "+
				"give -k1-version, the k_index the old index was built with. Nothing has been changed", given)
		}
		return both(false, rotatesvc.RollbackShards, rotatesvc.PromoteShards, func() error {
			return r.Rollback(ctx, *lockTimeout, k1)
		})

	case "drop-v1":
		// Section 10.1 is emphatic that this is the wrong place to save space.
		log.Warn("dropping the retired generation degrades rollback from an " +
			"instant pointer flip to a 2-3 hour rebuild from the vault")
		if !*yes && !confirm("drop the retired v1 generation") {
			return errors.New("aborted")
		}
		// Asked after the answer, which can take its time: what is dropped has to be the
		// generation that is not in use.
		retired, _, err := r.Tables(ctx)
		if err != nil {
			return err
		}
		if !retired {
			return errors.New("the tables are not swapped, so there is no retired generation; nothing has been dropped")
		}
		if *shardDir != "" {
			release, err := shards.LockGeneration()
			if err != nil {
				return err
			}
			defer release()
			if err := shards.CheckSettled(); err != nil {
				return fmt.Errorf("nothing has been dropped: %w", err)
			}
			if err := cfg.Settled(ctx); err != nil {
				return fmt.Errorf("nothing has been dropped: %w", err)
			}
			if err := rotatesvc.DropRetainedShards(shards, *partitions); err != nil {
				return err
			}
		}
		return r.DropRetiredTable(ctx)

	default:
		usage()
		return fmt.Errorf("unknown phase %q", phase)
	}
}

// prove has the running hmacsvc's k_index compared with cards of the live index, or with
// those of the next one for a version that is named. This process never has that key.
func prove(ctx context.Context, log *slog.Logger, cfg rotatesvc.Config, pool *pgxpool.Pool, dek *rotatesvc.Keyset, socket string, live, next, n int, all, list bool) error {
	if socket == "" {
		return errors.New("-hmac-socket is required: it is the running hmacsvc's key that is proved")
	}
	if list && !all {
		return errors.New("-misplaced is for prove -all, which reads every card")
	}
	version, table := live, cfg.V1Table
	if next != 0 {
		version, table = next, cfg.V2Table
	}
	if version < 0 || version > math.MaxUint16 {
		return errors.New("-k1-version or -k2-version is not a version")
	}
	r, err := rotatesvc.New(cfg, pool, dek, mustDummyK2())
	if err != nil {
		return err
	}
	defer func() { _ = r.Destroy() }()
	c, err := hmacwire.DialPool(socket, 1, 30*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	hash := func(pans [][]byte) ([]index.Key, error) {
		out := make([]index.Key, len(pans))
		return out, c.SumBatchVersions(out, nil, pans, uint16(version), 0) // #nosec G115 -- checked above
	}
	used := func() int { return int(c.Version()) }
	var rows int64
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&rows); err != nil {
		return err
	}
	if !all {
		p, err := r.Prove(ctx, table, n, hash, used)
		if err != nil {
			return err
		}
		log.Info("k_index proved and recorded", "index", table, "cards", p.Cards, "of", rows)
		fmt.Printf("%s: %d of %d cards were compared, and all are where this k_index puts them, so it is the one the index was built with.\n", table, p.Cards, rows)
		if int64(p.Cards) < rows {
			fmt.Printf("They are from all over the index, the newest, and %[1]d evenly along token_id: a run under another key that spans more than 1/%[1]d of the ids would have been met. "+
				"A shorter one is not excluded; -all compares every card.\n", rotatesvc.AlongIDs)
		}
		return nil
	}
	return proveAll(ctx, log, r, table, hash, used, list)
}

// proveAll compares every card, and says what is under another key: how much, from which
// row to which, and how many cards have a token under each.
func proveAll(ctx context.Context, log *slog.Logger, r *rotatesvc.Rotator, table string, hash rotatesvc.Hash, used rotatesvc.Version, list bool) error {
	rows, said := io.Discard, io.Writer(os.Stdout)
	if list {
		rows, said = os.Stdout, os.Stderr // what is printed can be kept in a file
		fmt.Fprintln(rows, "token_id,created_at,token,other_token_id,other_created_at,other_token")
	}
	var first, last rotatesvc.Row
	misplaced, twice := 0, 0
	p, err := r.ProveAll(ctx, table, hash, used, func(m rotatesvc.Misplaced) error {
		if misplaced++; misplaced == 1 {
			first = m.Row
		}
		last = m.Row
		other := ",,"
		if m.Other.ID != 0 {
			twice++
			other = fmt.Sprintf("%d,%s,%x", m.Other.ID, m.Other.At.UTC().Format(time.RFC3339Nano), m.Other.Token[:])
		}
		_, err := fmt.Fprintf(rows, "%d,%s,%x,%s\n", m.Row.ID, m.Row.At.UTC().Format(time.RFC3339Nano), m.Row.Token[:], other)
		return err
	})
	if misplaced > 0 {
		fmt.Fprintf(said, "%s: %d of %d rows were written under another k_index, the first with token_id %d at %s, the last with %d at %s.\n"+
			"%d of their cards have a row under this one as well, and so two tokens.\n",
			table, misplaced, p.Cards, first.ID, first.At.UTC().Format(time.RFC3339), last.ID, last.At.UTC().Format(time.RFC3339), twice)
	}
	if err != nil {
		return err
	}
	log.Info("k_index proved and recorded", "index", table, "cards", p.Cards)
	fmt.Fprintf(said, "%s: every one of %d cards is where this k_index puts it\n", table, p.Cards)
	return nil
}

// confirm requires an explicit yes on stdin.
//
// Section 14 leaves dual control as an open policy question. This is not dual
// control — one operator's confirmation is not two — but it does stop a
// destructive phase from running because a shell history entry was recalled.
func confirm(what string) bool {
	fmt.Fprintf(os.Stderr, "About to %s. Type 'yes' to continue: ", what)
	var answer string
	fmt.Scanln(&answer)
	return strings.TrimSpace(answer) == "yes"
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

// The watermark phase needs a Rotator only for its database handle, and holding
// real keys to read one integer would widen the window for no reason.
func mustDummyKeyset() *rotatesvc.Keyset {
	ring, _ := keys.NewRing(keys.PurposeDEK, false)
	material := make([]byte, keys.Size)
	material[0] = 1
	k, _ := ring.Load(keys.PurposeDEK, 1, material)
	ks, _ := rotatesvc.NewKeyset(k)
	return ks
}

func mustDummyK2() *keys.Key {
	ring, _ := keys.NewRing(keys.PurposeIndex, false)
	material := make([]byte, keys.Size)
	material[0] = 1
	k, _ := ring.Load(keys.PurposeIndex, 1, material)
	return k
}

// envOr returns the environment value or a default.
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
