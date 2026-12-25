// Command tok-keys makes, moves and re-wraps the wrapped keys that hmacsvc,
// vaultsvc and rotate open with -key-custody. It is a custodian's tool: no
// service runs it, and no key is ever printed or written in the clear.
//
//	tok-keys new    -key dek -version 2      a new key, made here and wrapped
//	tok-keys move   -key dek -version 1      the key the present custody holds, wrapped
//	tok-keys match  -key dek -version 1      whether the wrapped key is the one the present custody holds
//	tok-keys open   -key dek -version 1      whether it opens now, as the identity given
//	tok-keys rewrap -key dek -version 2      wrapped again, after the KMS key rolled over
//
// move and match read the present custody as the services do: Vault KV with the
// -from-vault-* flags, or -from-key-file. They change nothing there. match exits 0
// only if it opened the wrapped key now and it is the same key, which is what a
// copy may be destroyed on; the identity it needs is the service's own.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/core/tlsconf"
	"github.com/xogtatech/artio-custody/keycustody"
	"github.com/xogtatech/artio-keyring/core/hygiene"
)

// version is set at link time, as the estate release does.
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("tok-keys failed", "error", err)
		os.Exit(1)
	}
}

const usage = "usage: tok-keys new|move|match|open|rewrap -key k_index|dek -version N -vault-id ID -key-custody KMS -wrapped-keys DIR -kms-key-index|-kms-key-dek KEY"

func run(args []string) error {
	if len(args) == 1 && (args[0] == "-version" || args[0] == "--version") {
		fmt.Println("tok-keys", version)
		return nil
	}
	if len(args) < 3 || args[1] != "-key" {
		return errors.New(usage)
	}
	cmd, purpose := args[0], keys.Purpose(args[2])
	if purpose != keys.PurposeIndex && purpose != keys.PurposeDEK {
		return fmt.Errorf("-key is k_index or dek, not %q", purpose)
	}

	// The present custody's flags are a flag set of their own: given together
	// in a service they are a mistake, and here they are the two ends of a move.
	fs := flag.NewFlagSet("tok-keys "+cmd, flag.ExitOnError)
	var (
		keyVersion = fs.Int("version", 0, "the key's version, the number rows record; required")
		require    = fs.Bool(keys.RequireSecretFilesFlag, false, keys.RequireSecretFilesUsage)
		allow      = fs.Bool(keys.AllowEnvSecretsFlag, false, keys.AllowEnvSecretsUsage)
		dev        = fs.Bool("dev-allow-unprotected-memory", false, "run where mlockall and prctl are unavailable — never in production")
	)
	custody := keycustody.Register(fs, purpose)
	custody.RegisterVaultID()
	var from keys.ProviderConfig
	var loopback *bool
	if cmd == "move" || cmd == "match" {
		fs.StringVar(&from.VaultAddress, "from-vault-addr", "", "the Vault whose KV holds the key now")
		fs.StringVar(&from.VaultMount, "from-vault-mount", "secret", "its KV v2 mount")
		fs.StringVar(&from.VaultPrefix, "from-vault-prefix", "tokenization", "the path under the mount")
		fs.StringVar(&from.RoleID, "from-vault-role-id", "", "AppRole role_id")
		fs.StringVar(&from.SecretIDFile, "from-vault-secret-id-file", "", "file holding the AppRole secret_id")
		fs.StringVar(&from.TokenFile, "from-vault-token-file", "", "file holding a Vault token, instead of an AppRole")
		fs.StringVar(&from.VaultCACertFile, "from-vault-ca-cert", "", "the CA that signed that Vault's certificate")
		fs.StringVar(&from.KeyFile, "from-key-file", "", "the development key file that holds the key now")
		loopback = fs.Bool(tlsconf.AllowLoopbackHTTPFlag, false, tlsconf.AllowLoopbackHTTPUsage)
	}
	_ = fs.Parse(args[3:])
	if *keyVersion < 1 || !custody.Enabled() || fs.NArg() > 0 {
		return errors.New(usage)
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)
	if _, err := netproxy.Startup(log); err != nil {
		return err
	}
	if _, err := hygiene.MustApply(*dev); err != nil {
		return err
	}
	strict, err := keys.SecretFilesRequired(*require, *allow)
	if err != nil {
		return err
	}
	to, err := custody.Provider("", strict, log)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), keycustody.StartTimeout)
	defer cancel()
	defer to.Close(ctx)

	// present is the key as the present custody holds it.
	present := func() ([]byte, error) {
		from.RequireSecretFiles, from.Logger = strict, log
		var err error
		if from.AllowLoopbackHTTP, err = tlsconf.LoopbackHTTPAllowed(*loopback); err != nil {
			return nil, err
		}
		source, err := keys.NewProvider(ctx, from)
		if err != nil {
			return nil, err
		}
		return source.FetchVersion(ctx, purpose, *keyVersion)
	}

	var path string
	switch cmd {
	case "new":
		material := make([]byte, keys.Size)
		defer clear(material)
		if _, err := rand.Read(material); err != nil {
			return err
		}
		path, err = to.Store(ctx, purpose, *keyVersion, material)
	case "move":
		var material []byte
		if material, err = present(); err != nil {
			return err
		}
		defer clear(material)
		path, err = to.Store(ctx, purpose, *keyVersion, material)
	case "match":
		var material []byte
		if material, err = present(); err != nil {
			return err
		}
		if err := to.Match(ctx, purpose, *keyVersion, material); err != nil {
			return err
		}
		fmt.Printf("%s v%d: the wrapped key is the same key\n", purpose, *keyVersion)
		return nil
	case "open":
		material, err := to.FetchVersion(ctx, purpose, *keyVersion)
		if err != nil {
			return err
		}
		clear(material)
		fmt.Printf("%s v%d: opened\n", purpose, *keyVersion)
		return nil
	case "rewrap":
		path, err = to.Rewrap(ctx, purpose, *keyVersion)
	default:
		return errors.New(usage)
	}
	if err != nil {
		return err
	}
	for _, w := range to.Warnings(ctx, purpose) {
		log.Warn("the KMS key: " + w)
	}
	fmt.Println(path)
	return nil
}
