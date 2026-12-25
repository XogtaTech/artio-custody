// Command tok-keys makes and changes the key set that hmacsvc, vaultsvc and rotate
// open with -key-set: k_index and the DEK, wrapped so that only a KMS opens them. No
// service runs it, and no key is ever printed or written in the clear.
//
//	tok-keys set <command>    init, switch, back, retire, add, check, approve and others;
//	                          without one it lists them
//	tok-keys match            whether a set holds the keys the present custody holds
//
// "set init" and match read the present custody as the services do: Vault KV with the
// -from-vault-* flags, or -from-key-file, and in it the versions named with -from. They
// change nothing there. match exits 0 only if it opened every key in the set now and
// they are the same ones, which is what the other copy may be destroyed on.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/core/tlsconf"
	"github.com/xogtatech/artio-custody/keycustody"
	"github.com/xogtatech/artio-keyring/core/hygiene"
	"github.com/xogtatech/artio-keyring/kms/set"
)

// version is set at link time, as the estate release does.
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("tok-keys failed", "error", err)
		os.Exit(1)
	}
}

const usage = "usage: tok-keys set <command> ... | match -key-set DIR -from KEY.VERSION... -from-vault-addr ..."

// present is the custody there was, and which keys in it are the vault's.
type present struct {
	keys.ProviderConfig
	loopback, require, allow, dev bool
	want                          []set.Key
}

func (p *present) flags(fs *flag.FlagSet) {
	fs.Func("from", "a key the present custody holds, k_index.<version> or dek.<version>; once for each", func(v string) error {
		kind, n, _ := strings.Cut(v, ".")
		version, err := strconv.Atoi(n)
		if err != nil || version < 1 || (kind != keycustody.Kinds[0] && kind != keycustody.Kinds[1]) {
			return errors.New("not k_index.<version> or dek.<version>")
		}
		p.want = append(p.want, set.Key{Kind: kind, Version: version})
		return nil
	})
	fs.StringVar(&p.VaultAddress, "from-vault-addr", "", "the Vault whose KV holds the keys now")
	fs.StringVar(&p.VaultMount, "from-vault-mount", "secret", "its KV v2 mount")
	fs.StringVar(&p.VaultPrefix, "from-vault-prefix", "tokenization", "the path under the mount")
	fs.StringVar(&p.RoleID, "from-vault-role-id", "", "AppRole role_id")
	fs.StringVar(&p.SecretIDFile, "from-vault-secret-id-file", "", "file holding the AppRole secret_id")
	fs.StringVar(&p.TokenFile, "from-vault-token-file", "", "file holding a Vault token, instead of an AppRole")
	fs.StringVar(&p.VaultCACertFile, "from-vault-ca-cert", "", "the CA that signed that Vault's certificate")
	fs.StringVar(&p.KeyFile, "from-key-file", "", "the development key file that holds the keys now")
	fs.BoolVar(&p.loopback, tlsconf.AllowLoopbackHTTPFlag, false, tlsconf.AllowLoopbackHTTPUsage)
	fs.BoolVar(&p.require, keys.RequireSecretFilesFlag, false, keys.RequireSecretFilesUsage)
	fs.BoolVar(&p.allow, keys.AllowEnvSecretsFlag, false, keys.AllowEnvSecretsUsage)
	fs.BoolVar(&p.dev, "dev-allow-unprotected-memory", p.dev, "run where mlockall and prctl are unavailable — never in production")
}

// open reads the keys that -from names.
func (p *present) open(ctx context.Context, log *slog.Logger) (set.Keys, error) {
	if len(p.want) == 0 {
		return nil, errors.New("-from is needed, once for each key the vault has")
	}
	var err error
	p.Logger = log
	if p.RequireSecretFiles, err = keys.SecretFilesRequired(p.require, p.allow); err != nil {
		return nil, err
	}
	if p.AllowLoopbackHTTP, err = tlsconf.LoopbackHTTPAllowed(p.loopback); err != nil {
		return nil, err
	}
	source, err := keys.NewProvider(ctx, p.ProviderConfig)
	if err != nil {
		return nil, err
	}
	got := set.Keys{}
	for _, n := range p.want {
		k, err := source.FetchVersion(ctx, keys.Purpose(n.Kind), n.Version)
		if err != nil {
			got.Clear()
			return nil, fmt.Errorf("%s as the present custody has it: %w", n, err)
		}
		got[n] = k
	}
	return got, nil
}

func run(args []string) error {
	if len(args) == 1 && (args[0] == "-version" || args[0] == "--version") {
		fmt.Println("tok-keys", version)
		return nil
	}
	if len(args) == 0 {
		return errors.New(usage)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)
	if _, err := netproxy.Startup(log); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*keycustody.StartTimeout)
	defer cancel()

	switch args[0] {
	case "set":
		// On an approver's machine there may be no memory protection to have. What it
		// holds for a moment is the approver's own key.
		from := present{dev: len(args) > 1 && strings.HasPrefix(args[1], "approve")}
		vaultID, dsnFile := "", ""
		return set.Command{
			Program: "tok-keys set", Kinds: keycustody.Kinds, Log: log,
			Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
			Flags: func(fs *flag.FlagSet) {
				from.flags(fs)
				fs.StringVar(&vaultID, "vault-id", "", "with init, which vault the keys are for (SELECT vault_id FROM custody_vault)")
				fs.StringVar(&dsnFile, "dsn-file", "", "with remove, the file with the DSN of the vault's database, which is asked what still needs a key")
			},
			Before: func() error { _, err := hygiene.MustApply(from.dev); return err },
			New: func(string) ([]byte, error) {
				k := make([]byte, keys.Size)
				_, err := rand.Read(k)
				return k, err
			},
			Needed: func(ctx context.Context, n set.Key, key []byte) (bool, error) {
				dsn, err := keys.ReadSecretFile(dsnFile)
				if err != nil {
					return true, fmt.Errorf("-dsn-file: %w", err)
				}
				db, err := pgxpool.New(ctx, string(dsn))
				if err != nil {
					return true, err
				}
				defer db.Close()
				return keycustody.Needed(ctx, db, n, key)
			},
			Plain: func(ctx context.Context) (string, set.Keys, error) {
				if vaultID == "" {
					return "", nil, errors.New("-vault-id is needed: every wrapped key is bound to its vault")
				}
				got, err := from.open(ctx, log)
				return vaultID, got, err
			},
		}.Run(ctx, args[1:])
	case "match":
		var from present
		fs := flag.NewFlagSet("tok-keys match", flag.ContinueOnError)
		from.flags(fs)
		dir := fs.String("key-set", "", "the directory of the key set in use")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *dir == "" || fs.NArg() > 0 {
			return errors.New(usage)
		}
		if _, err := hygiene.MustApply(from.dev); err != nil {
			return err
		}
		plain, err := from.open(ctx, log)
		if err != nil {
			return err
		}
		defer plain.Clear()
		_, sealed, err := set.OpenCurrent(ctx, log, *dir)
		if err != nil {
			return err
		}
		defer sealed.Clear()
		if err := keycustody.Match(plain, sealed); err != nil {
			return err
		}
		fmt.Printf("%d keys, each the same in the set and where it was\n", len(plain))
		return nil
	}
	return errors.New(usage)
}
