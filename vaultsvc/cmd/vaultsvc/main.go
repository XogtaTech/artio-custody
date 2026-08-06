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
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pci.internal/tokenization/core/hygiene"
	"pci.internal/tokenization/core/keys"
	"pci.internal/tokenization/core/token"
	"pci.internal/tokenization/fileio"
	"pci.internal/tokenization/vaultsvc"
	"pci.internal/tokenization/vaultsvc/vaultstore"
)

func main() {
	if err := run(); err != nil {
		slog.Error("vaultsvc failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		addr = flag.String("addr", "127.0.0.1:8443",
			"listen address; the gateway and the tokenize service are the only permitted sources")
		dsn = flag.String("dsn", os.Getenv("VAULT_DSN"),
			"Postgres DSN; prefer the environment over the command line")
		keyFile = flag.String("key-file", "",
			"development key file; prefer Vault")
		dekVersions = flag.String("dek-versions", "",
			"comma-separated DEK versions to load for decryption, e.g. 1,2; defaults to the newest alone")
		currentDEK = flag.Int("current-dek", 0,
			"DEK version new writes use; defaults to the newest loaded")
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
			"AppRole secret_id; prefer -vault-secret-id-file, a command line is public")
		vaultSecretIDFile = flag.String("vault-secret-id-file", os.Getenv("VAULT_SECRET_ID_FILE"),
			"file holding the AppRole secret_id")
		vaultToken = flag.String("vault-token", os.Getenv("VAULT_TOKEN"),
			"static Vault token; development and break-glass only")
		vaultCACert = flag.String("vault-ca-cert", os.Getenv("VAULT_CACERT"),
			"CA bundle pinning Vault's certificate")
		vaultInsecure = flag.Bool("vault-insecure", os.Getenv("VAULT_SKIP_VERIFY") != "",
			"skip Vault TLS verification — development only")
		// Bulk export file mode (design section 7). When -export-in is set, the
		// process reads a token column from a file, seals the detokenized PANs to
		// the recipient's key, writes the artifact, and exits. It runs here, on
		// the node that already holds the DEK, and its output is envelope-
		// encrypted — never a plaintext table on our disk.
		exportIn      = flag.String("export-in", "", "read a token column from this parquet/avro file, bulk-export and exit")
		exportOut     = flag.String("export-out", "", "write the sealed export here")
		exportTokCol  = flag.String("token-column", "token", "name of the token column in the input file")
		recipientKey  = flag.String("recipient-key", "", "file holding the recipient's X25519 public key (32 raw bytes or hex)")
		recipientName = flag.String("recipient-name", "", "recipient identity, for the manifest and audit")
		exportPrin    = flag.String("export-principal", "", "principal requesting the export (must not be an approver)")
		exportApprov  = flag.String("approvals", "", "comma-separated approver identities (dual control)")
		exportTTL     = flag.Duration("export-ttl", 0, "artifact lifetime; 0 uses the policy default")
		exportBatch   = flag.Int("export-batch", fileio.DefaultBatchRows, "rows per read batch in export mode")

		logLevel = flag.String("log-level", "info", "debug, info, warn or error")
	)
	flag.Parse()

	log := newLogger(*logLevel)
	slog.SetDefault(log)

	// 1. Hygiene first.
	report, err := hygiene.MustApply(*devUnprotected)
	if err != nil {
		return err
	}
	log.Info("memory hygiene", "report", report.String())
	if !report.Supported {
		log.Warn("running without memory protections — development only, " +
			"the DEK is readable from this process")
	}

	// 2. Fetch the DEKs. The ring permits only PurposeDEK, so this process has
	//    no code path by which it could obtain k_index.
	provider, err := keys.NewProvider(context.Background(), keys.ProviderConfig{
		VaultAddress:              *vaultAddr,
		VaultMount:                *vaultMount,
		VaultPrefix:               *vaultPrefix,
		RoleID:                    *vaultRoleID,
		SecretID:                  *vaultSecretID,
		SecretIDFile:              *vaultSecretIDFile,
		Token:                     *vaultToken,
		VaultCACertFile:           *vaultCACert,
		VaultInsecureSkipTLS:      *vaultInsecure,
		KeyFile:                   *keyFile,
		AllowInsecureKeyFilePerms: *devInsecureKeyPerms,
		Logger:                    log,
	})
	if err != nil {
		return err
	}
	ring, err := keys.NewRing(keys.PurposeDEK, report.Supported)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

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

	for _, v := range parseVersions(*dekVersions) {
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
	log.Info("DEKs loaded",
		"versions", keyset.Versions(),
		"current", keyset.Current(),
		"locked", newest.Locked())

	if *dsn == "" {
		return errors.New("no database configured: set VAULT_DSN or pass -dsn")
	}
	pool, err := pgxpool.New(ctx, *dsn)
	if err != nil {
		return fmt.Errorf("connecting to Postgres: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("pinging Postgres: %w", err)
	}

	store, err := vaultstore.New(pool, "vault")
	if err != nil {
		return err
	}
	vault, err := vaultsvc.New(store, keyset, vaultsvc.NewSlogAuditor(log), log)
	if err != nil {
		return err
	}

	// Export file mode: seal one file and exit. The DEK is already loaded above,
	// which is exactly where section 7 says this belongs.
	if *exportIn != "" {
		return runFileExport(log, vault, fileExportConfig{
			in: *exportIn, out: *exportOut, tokenCol: *exportTokCol,
			recipientKeyFile: *recipientKey, recipientName: *recipientName,
			principal: *exportPrin, approvals: splitCSV(*exportApprov),
			ttl: *exportTTL, batchRows: *exportBatch,
		})
	}

	auth, err := loadPrincipals(*principalsFile)
	if err != nil {
		return err
	}
	handler, err := vaultsvc.NewHandler(vault, auth, log)
	if err != nil {
		return err
	}

	// 3. Serve.
	srv := vaultsvc.Server(*addr, handler)
	log.Info("vault service listening", "addr", *addr)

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

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

type fileExportConfig struct {
	in, out          string
	tokenCol         string
	recipientKeyFile string
	recipientName    string
	principal        string
	approvals        []string
	ttl              time.Duration
	batchRows        int
}

// runFileExport reads a token column from a file and writes a sealed bulk export
// (design section 7). The output is envelope-encrypted to the recipient's key
// before it touches the output path, so a killed run or a misconfigured
// destination leaks ciphertext, not card numbers. It is written to a temp file
// and renamed on success so a partial artifact is never left where a downstream
// job could read it.
func runFileExport(log *slog.Logger, vault *vaultsvc.Vault, cfg fileExportConfig) error {
	if cfg.out == "" {
		return errors.New("-export-in requires -export-out")
	}
	if cfg.principal == "" {
		return errors.New("-export-in requires -export-principal, for the audit trail")
	}
	pub, err := loadRecipientKey(cfg.recipientKeyFile)
	if err != nil {
		return err
	}

	tokens, err := readTokenColumn(cfg.in, cfg.tokenCol, cfg.batchRows)
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		return errors.New("export: the input file yielded no tokens")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	tmp := cfg.out + ".partial"
	outF, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}

	stats, xerr := vault.Export(ctx, cfg.principal, vaultsvc.DefaultExportPolicy, vaultsvc.ExportRequest{
		Tokens:        tokens,
		RecipientName: cfg.recipientName,
		RecipientKey:  pub,
		Approvals:     cfg.approvals,
		TTL:           cfg.ttl,
	}, outF)
	// A not-found error still produces a well-formed artifact, so close and keep
	// it, but surface the error. Any other error discards the partial output.
	closeErr := outF.Close()
	var notFound *vaultsvc.ErrTokensNotFound
	if xerr != nil && !errors.As(xerr, &notFound) {
		os.Remove(tmp)
		return fmt.Errorf("export: %w", xerr)
	}
	if closeErr != nil {
		os.Remove(tmp)
		return closeErr
	}
	if err := os.Rename(tmp, cfg.out); err != nil {
		os.Remove(tmp)
		return err
	}

	log.Info("bulk export written",
		"out", cfg.out, "rows", stats.Rows, "missing", stats.Missing,
		"bytes", stats.Bytes, "expires_at", stats.ExpiresAt)
	if xerr != nil {
		// Report the missing-token condition without failing the artifact.
		log.Warn("export completed with missing tokens — see section 7 on orphans",
			"missing", stats.Missing)
		return xerr
	}
	return nil
}

// readTokenColumn streams the token column out of a parquet/avro file and parses
// each into a token. Malformed tokens fail the export rather than silently
// dropping rows — a skipped row in a bulk job is how an orphan hides for months.
func readTokenColumn(path, column string, batchRows int) ([]token.Token, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cr fileio.ColumnReader
	switch fileio.DetectFormat(path) {
	case fileio.Parquet:
		info, serr := f.Stat()
		if serr != nil {
			return nil, serr
		}
		cr, err = fileio.OpenParquetColumn(f, info.Size(), column)
	case fileio.Avro:
		cr, err = fileio.OpenAvroColumn(f, column)
	default:
		return nil, fmt.Errorf("cannot tell the format of %q from its extension", path)
	}
	if err != nil {
		return nil, err
	}
	defer cr.Close()

	if batchRows <= 0 {
		batchRows = fileio.DefaultBatchRows
	}
	var tokens []token.Token
	for {
		buf := make([][]byte, 0, batchRows)
		buf, rerr := cr.Read(buf, batchRows)
		for i, b := range buf {
			t, perr := token.Parse(string(b))
			if perr != nil {
				return nil, fmt.Errorf("export: row %d has an invalid token: %w", len(tokens)+i, perr)
			}
			tokens = append(tokens, t)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	return tokens, nil
}

// loadRecipientKey reads an X25519 public key: 32 raw bytes, or their hex.
func loadRecipientKey(path string) (*ecdh.PublicKey, error) {
	if path == "" {
		return nil, errors.New("export: -recipient-key is required; the output must be sealed to someone")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b := raw
	if len(b) != 32 {
		// Try hex, tolerating a trailing newline.
		decoded, derr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if derr != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("export: recipient key must be 32 raw bytes or 64 hex chars (X25519), got %d bytes", len(raw))
		}
		b = decoded
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("export: invalid X25519 public key: %w", err)
	}
	return pub, nil
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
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

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading principals: %w", err)
	}
	defer clear(raw)

	var table map[string]vaultsvc.Principal
	if err := json.Unmarshal(raw, &table); err != nil {
		return nil, fmt.Errorf("parsing principals: %w", err)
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

// envOr returns the environment value or a default.
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
