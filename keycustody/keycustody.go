// Package keycustody keeps k_index and the DEK so that only a KMS can open
// them: a keys.Provider over files that hold each key wrapped
// (artio-keyring/kms/wrapped), for the services and tools that hold one.
//
// The KMS is asked when a process starts and not again. Which KMS it is, is
// nobody's concern here: package kms/open makes one from its name.
//
// The present custody, keys in HashiCorp Vault's KV v2, stays the default and
// is not touched by this package (docs/adr/0001-keys-wrapped-by-a-kms.md).
package keycustody

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-keyring/kms/open"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// StartTimeout bounds everything one start asks of the KMS.
const StartTimeout = wrapped.StartTimeout

// Flags are a process's settings for this custody.
type Flags struct {
	fs      *flag.FlagSet
	custody *string
	dir     *string
	vaultID *string // nil in a process that reads it from the database
	kmsKeys map[keys.Purpose]*string
}

// Register adds the flags. purposes are the keys this process may hold: it gets
// a KMS key flag for each and none for another, which is the capability split
// in its configuration. The KMS's own policy is what enforces it.
func Register(fs *flag.FlagSet, purposes ...keys.Purpose) *Flags {
	f := &Flags{fs: fs, kmsKeys: map[keys.Purpose]*string{}}
	f.custody = fs.String("key-custody", "",
		"the KMS that opens this process's keys at start, which -wrapped-keys then holds: "+open.Names()+
			". Empty is the custody there was: Vault KV (-vault-addr), or -key-file for development")
	f.dir = fs.String("wrapped-keys", "",
		"with -key-custody: the directory of wrapped keys, one owner-only file for each, named <key>.<version> (k_index.1, dek.2)")
	for _, p := range purposes {
		f.kmsKeys[p] = fs.String(kmsKeyFlag(p), "", "with -key-custody: the KMS key that wraps "+string(p)+", as that KMS names it")
	}
	return f
}

// RegisterVaultID adds -vault-id, for a process with no database to read it
// from.
func (f *Flags) RegisterVaultID() {
	f.vaultID = f.fs.String("vault-id", "",
		"with -key-custody: which vault the keys are for (SELECT vault_id FROM custody_vault)")
}

func kmsKeyFlag(p keys.Purpose) string {
	if p == keys.PurposeIndex {
		return "kms-key-index"
	}
	return "kms-key-dek"
}

// Enabled is whether a KMS opens the keys.
func (f *Flags) Enabled() bool { return *f.custody != "" }

// presentCustody are the flags of the custody there was.
var presentCustody = []string{"key-file", "vault-addr", "vault-mount", "vault-prefix", "vault-role-id",
	"vault-secret-id", "vault-secret-id-file", "vault-token", "vault-token-file", "vault-ca-cert"}

// Provider returns the provider, whose keys are for the vault vaultID; empty
// takes -vault-id. requireFiles is keys.SecretFilesRequired's answer, for the
// KMS's own credentials.
func (f *Flags) Provider(vaultID string, requireFiles bool, log *slog.Logger) (*Provider, error) {
	if vaultID == "" && f.vaultID != nil {
		if vaultID = *f.vaultID; vaultID == "" {
			return nil, errors.New("-key-custody needs -vault-id")
		}
	}
	var both []string
	f.fs.Visit(func(fl *flag.Flag) {
		if slices.Contains(presentCustody, fl.Name) {
			both = append(both, "-"+fl.Name)
		}
	})
	if len(both) > 0 {
		return nil, fmt.Errorf("-key-custody %s and %s name two custodies; the KMS's address and identity come from its own environment variables",
			*f.custody, strings.Join(both, ", "))
	}
	if *f.dir == "" {
		return nil, errors.New("-key-custody needs -wrapped-keys")
	}
	kmsKeys := map[string]string{}
	seen := map[string]bool{}
	for p, name := range f.kmsKeys {
		if *name == "" {
			return nil, fmt.Errorf("-key-custody needs -%s", kmsKeyFlag(p))
		}
		if seen[*name] {
			return nil, errors.New("one KMS key wraps both k_index and the DEK: whoever may open one could open both. Give each its own")
		}
		seen[*name] = true
		kmsKeys[string(p)] = *name
	}
	backend, err := open.New(*f.custody, func(name string) (string, error) { return secret(name, requireFiles) })
	if err != nil {
		return nil, fmt.Errorf("-key-custody: %w", err)
	}
	return &Provider{dir: *f.dir, vaultID: vaultID,
		keeper: &wrapped.Keeper{Provider: backend, Name: *f.custody, Keys: kmsKeys, Log: log}}, nil
}

// Open returns the custody the flags choose: this one, for the vault vaultID, or
// the one there was, as present describes it. done gives back what opening keys
// needed; call it once the last key is open.
func (f *Flags) Open(ctx context.Context, vaultID string, present keys.ProviderConfig) (p keys.Provider, done func(), err error) {
	if !f.Enabled() {
		p, err = keys.NewProvider(ctx, present)
		return p, func() {}, err
	}
	w, err := f.Provider(vaultID, present.RequireSecretFiles, present.Logger)
	if err != nil {
		return nil, nil, err
	}
	return w, func() { w.Close(ctx) }, nil
}

// secret reads a KMS credential by the rule the services read theirs by.
func secret(name string, requireFiles bool) (string, error) {
	file, inline := os.Getenv(name+"_FILE"), os.Getenv(name)
	switch {
	case file != "" && inline != "":
		return "", fmt.Errorf("%w: %s and %s_FILE", keys.ErrSecretTwice, name, name)
	case file != "":
		b, err := keys.ReadSecretFile(file)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		defer clear(b)
		return string(b), nil
	case inline != "" && requireFiles:
		return "", fmt.Errorf("%w: %s; put it in an owner-only file and set %s_FILE to its path", keys.ErrSecretInline, name, name)
	}
	return inline, nil
}

// Provider is a keys.Provider over a directory of wrapped keys.
type Provider struct {
	dir     string
	vaultID string
	keeper  *wrapped.Keeper
}

var _ keys.Provider = (*Provider)(nil)

// FileName is the file a wrapped key is kept in.
func FileName(p keys.Purpose, version int) string { return string(p) + "." + strconv.Itoa(version) }

// Fetch opens the newest version of a key in the directory.
func (p *Provider) Fetch(ctx context.Context, purpose keys.Purpose) (int, []byte, error) {
	entries, err := os.ReadDir(p.dir)
	if err != nil {
		return 0, nil, fmt.Errorf("-wrapped-keys: %w", err)
	}
	newest := 0
	for _, e := range entries {
		if v, ok := strings.CutPrefix(e.Name(), string(purpose)+"."); ok {
			if n, err := strconv.Atoi(v); err == nil && n > newest && FileName(purpose, n) == e.Name() {
				newest = n
			}
		}
	}
	if newest == 0 {
		return 0, nil, fmt.Errorf("-wrapped-keys: %s holds no %s", p.dir, purpose)
	}
	material, err := p.FetchVersion(ctx, purpose, newest)
	return newest, material, err
}

// FetchVersion opens one version of a key.
func (p *Provider) FetchVersion(ctx context.Context, purpose keys.Purpose, version int) ([]byte, error) {
	form, err := keys.ReadSecretFile(filepath.Join(p.dir, FileName(purpose, version)))
	if err != nil {
		return nil, fmt.Errorf("-wrapped-keys: %w", err)
	}
	material, err := p.keeper.Open(ctx, p.binding(purpose, version), string(form))
	if errors.Is(err, wrapped.ErrNotWrapped) {
		return nil, fmt.Errorf("%s: %w: tok-keys wraps one", FileName(purpose, version), err)
	}
	if err != nil {
		return nil, fmt.Errorf("opening %s v%d: %w", purpose, version, err)
	}
	return material, nil
}

// Match opens a wrapped key and says whether it is material, which it clears.
// It is the proof that another copy of the key may be destroyed: what a service
// opened when it started says nothing of the file as it is now.
func (p *Provider) Match(ctx context.Context, purpose keys.Purpose, version int, material []byte) error {
	defer clear(material)
	got, err := p.FetchVersion(ctx, purpose, version)
	if err != nil {
		return err
	}
	defer clear(got)
	if len(got) != keys.Size || subtle.ConstantTimeCompare(got, material) != 1 {
		return fmt.Errorf("the wrapped %s v%d is not the key it is compared with", purpose, version)
	}
	return nil
}

// Close gives the KMS login back. The keys that were opened stay open.
func (p *Provider) Close(ctx context.Context) { p.keeper.Close(ctx) }

func (p *Provider) binding(purpose keys.Purpose, version int) wrapped.Binding {
	return wrapped.Binding{VaultID: p.vaultID, Kind: string(purpose), Version: version}
}

// Store wraps a key and writes its file, which must not be there yet: a version
// names one key for ever.
func (p *Provider) Store(ctx context.Context, purpose keys.Purpose, version int, material []byte) (path string, err error) {
	if len(material) != keys.Size {
		return "", fmt.Errorf("%s is %d bytes, not %d", purpose, len(material), keys.Size)
	}
	path = filepath.Join(p.dir, FileName(purpose, version))
	if _, err := os.Lstat(path); err == nil {
		return "", fmt.Errorf("%s exists: a version names one key", path)
	}
	form, err := p.keeper.Wrap(ctx, p.binding(purpose, version), material)
	if err != nil {
		return "", err
	}
	return path, write(path, form)
}

// Rewrap wraps a key again under the KMS key's current version and replaces its
// file. It is the same key.
func (p *Provider) Rewrap(ctx context.Context, purpose keys.Purpose, version int) (path string, err error) {
	path = filepath.Join(p.dir, FileName(purpose, version))
	form, err := keys.ReadSecretFile(path)
	if err != nil {
		return "", err
	}
	again, err := p.keeper.Rewrap(ctx, p.binding(purpose, version), string(form))
	if err != nil {
		return "", err
	}
	next := path + ".new"
	if err := write(next, again); err != nil {
		return "", err
	}
	return path, os.Rename(next, path)
}

// Warnings says what is wrong with a key's KMS key, where the KMS tells.
func (p *Provider) Warnings(ctx context.Context, purpose keys.Purpose) []string {
	return p.keeper.Warnings(ctx, string(purpose))
}

func write(path, form string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400) // #nosec G304 -- the operator's -wrapped-keys directory
	if err != nil {
		return err
	}
	_, err = f.WriteString(form + "\n")
	return errors.Join(err, f.Sync(), f.Close())
}
