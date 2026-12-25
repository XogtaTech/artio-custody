// Command hmacsvc runs the process that holds k_index.
//
// Startup order is load-bearing and is the reason this file exists separately
// from the server:
//
//  1. Apply memory hygiene — mlockall, RLIMIT_CORE=0, PR_SET_DUMPABLE=0.
//  2. Only then fetch the key.
//  3. Serve.
//  4. Zeroize on the way out.
//
// Step 1 before step 2 is not cosmetic. MCL_FUTURE covers pages faulted in
// later, but a key read into a page that was already swapped out is on disk
// before anything can lock it.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/core/tlsconf"
	"github.com/xogtatech/artio-custody/hmacsvc"
	"github.com/xogtatech/artio-custody/keycustody"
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
		slog.Error("hmacsvc failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		socket = flag.String("socket", "/run/tokenization/hmac.sock",
			"unix socket to listen on")
		keyFile = flag.String("key-file", "",
			"development key file; prefer Vault")
		keyVersion = flag.Int("key-version", 0,
			"k_index version to load. Pin it from the first install: 0 means every version in a "+
				"-key-set, and otherwise the newest, which changes the moment another is written to Vault")
		extraVersions = flag.String("dual-write-versions", "",
			"comma-separated additional k_index versions to load, for rotation "+
				"dual-write (design section 10.1 step A2)")
		maxConns = flag.Int("max-connections", 256,
			"concurrent client limit")
		idleTimeout = flag.Duration("idle-timeout", 10*time.Minute,
			"close connections idle for this long")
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
		logLevel          = flag.String("log-level", "info", "debug, info, warn or error")
	)
	custody := keycustody.Register(flag.CommandLine, keys.PurposeIndex)
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("tok-hmacsvc", version)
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

	log := newLogger(*logLevel)
	slog.SetDefault(log)
	// Before any connection: a malformed HTTPS_PROXY is refused, and the
	// startup log records the proxy in use (redacted) or proxy=null.
	if _, err := netproxy.Startup(log); err != nil {
		return err
	}

	// 1. Hygiene first, before any key material exists in the process.
	report, err := hygiene.MustApply(*devUnprotected)
	if err != nil {
		return err
	}
	log.Info("memory hygiene", "report", report.String())
	// A locked heap can only grow, so it is capped and paced here — see hygiene.HeapPolicy.
	log.Info("heap policy", "report", hygiene.ApplyHeapPolicy(report.Locked()).String())
	if !report.Supported {
		log.Warn("running without memory protections — development only, " +
			"key material is readable from this process")
	}

	// 2. Fetch the key. The ring is restricted to k_index, so this process has
	//    no code path by which it could obtain a DEK even if asked.
	strict, err := keys.SecretFilesRequired(*requireSecretFiles, *allowEnvSecrets)
	if err != nil {
		return err
	}
	provider, closeCustody, err := custody.Open(context.Background(), "", keys.ProviderConfig{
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
	ring, err := keys.NewRing(keys.PurposeIndex, report.Supported)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), keycustody.StartTimeout)
	defer cancel()
	var (
		version  = *keyVersion
		material []byte
	)
	if version == 0 {
		version, material, err = provider.Fetch(ctx, keys.PurposeIndex)
	} else {
		material, err = provider.FetchVersion(ctx, keys.PurposeIndex, version)
	}
	if err != nil {
		return fmt.Errorf("fetching k_index: %w", err)
	}

	// Load takes ownership of material and zeroes it.
	key, err := ring.Load(keys.PurposeIndex, version, material)
	if err != nil {
		return fmt.Errorf("loading k_index: %w", err)
	}
	loaded := []*keys.Key{key}

	// Additional generations, only during a rotation. Holding two k_index
	// versions is not a widening of this process's capability — it already
	// holds k_index, and both versions are the same kind of secret.
	// So has a key set that is not pinned: which of its keys is meant is then in every
	// request, and one that is added for a rotation changes nothing.
	extras := parseVersions(*extraVersions)
	if *keyVersion == 0 && len(extras) == 0 {
		if extras, err = keycustody.Versions(ctx, provider, keys.PurposeIndex); err != nil {
			return err
		}
	}
	for _, v := range extras {
		if v == version {
			continue
		}
		extraMaterial, err := provider.FetchVersion(ctx, keys.PurposeIndex, v)
		if err != nil {
			return fmt.Errorf("fetching k_index v%d: %w", v, err)
		}
		extra, err := ring.Load(keys.PurposeIndex, v, extraMaterial)
		if err != nil {
			return fmt.Errorf("loading k_index v%d: %w", v, err)
		}
		loaded = append(loaded, extra)
	}

	closeCustody() // nothing below asks for a key

	// 4, declared here so it runs on every exit path including a failed
	// Listen. Section 11's key window: between runs the key is absent from
	// memory entirely.
	defer func() {
		for _, k := range loaded {
			if err := k.Destroy(); err != nil {
				log.Error("zeroizing k_index", "version", k.Version(), "error", err)
				return
			}
		}
		log.Info("k_index zeroized", "versions", len(loaded))
	}()

	srv, err := hmacsvc.New(hmacsvc.Config{
		SocketPath:     *socket,
		IdleTimeout:    *idleTimeout,
		MaxConnections: *maxConns,
		Logger:         log,
	}, loaded...)
	if err != nil {
		return err
	}
	if err := srv.Listen(); err != nil {
		return err
	}

	// 3. Serve until signalled.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve() }()

	select {
	case sig := <-stop:
		log.Info("shutting down", "signal", sig.String())
	case err := <-errCh:
		if err != nil {
			srv.Close()
			return err
		}
	}

	if err := srv.Close(); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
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

	// Text rather than JSON, and to stderr: this process should not be
	// shipping structured logs to a collector that might also receive a crash
	// report. Section 11 requires this process to be scrubbed from crash
	// telemetry, and the fewer places its output lands, the easier that is.
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

// envOr returns the environment value or a default.
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
