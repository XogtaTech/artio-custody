// Package keycustody keeps k_index and the DEK so that only a KMS can open
// them: a keys.Provider over the vault's key set (artio-keyring/kms/set), for
// the services and tools that hold one.
//
// The KMS is asked when a process starts and not again. Which KMS it is, is
// nobody's concern here: it is in the set.
//
// The present custody, keys in HashiCorp Vault's KV v2, stays the default and
// is not touched by this package (docs/adr/0001-keys-wrapped-by-a-kms.md).
package keycustody

import (
	"bytes"
	"context"
	"crypto/subtle"
	"flag"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-keyring/kms/set"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

// StartTimeout bounds everything one start asks of the KMS.
const StartTimeout = wrapped.StartTimeout

// Kinds are the keys a vault's set holds, by the names core gives them.
var Kinds = []string{string(keys.PurposeIndex), string(keys.PurposeDEK)}

// Flags are a process's settings for this custody.
type Flags struct {
	fs       *flag.FlagSet
	dir      *string
	purposes []keys.Purpose
}

// Register adds the flag. purposes are the keys this process may hold: it asks for
// no other, and the identity it has in the set opens no other. The KMS's own policy
// is what enforces that.
func Register(fs *flag.FlagSet, purposes ...keys.Purpose) *Flags {
	return &Flags{fs: fs, purposes: purposes, dir: fs.String("key-set", "",
		"the directory of the vault's key set in use, whose keys a KMS opens at start (see tok-keys set). "+
			"Empty is the custody there was: Vault KV (-vault-addr), or -key-file for development")}
}

// Enabled is whether a KMS opens the keys.
func (f *Flags) Enabled() bool { return *f.dir != "" }

// presentCustody are the flags of the custody there was.
var presentCustody = []string{"key-file", "vault-addr", "vault-mount", "vault-prefix", "vault-role-id",
	"vault-secret-id", "vault-secret-id-file", "vault-token", "vault-token-file", "vault-ca-cert"}

// Open returns the custody the flags choose: the key set, which has to be of the vault
// vaultID when a process knows which one it serves, or the one there was, as present
// describes it. done forgets what was opened and not used; call it once the last key is
// loaded.
func (f *Flags) Open(ctx context.Context, vaultID string, present keys.ProviderConfig) (p keys.Provider, done func(), err error) {
	if !f.Enabled() {
		p, err = keys.NewProvider(ctx, present)
		return p, func() {}, err
	}
	var both []string
	f.fs.Visit(func(fl *flag.Flag) {
		if slices.Contains(presentCustody, fl.Name) {
			both = append(both, "-"+fl.Name)
		}
	})
	if len(both) > 0 {
		return nil, nil, fmt.Errorf("-key-set and %s name two custodies; the KMS's address and the identity for it are in the set", strings.Join(both, ", "))
	}
	s := &Provider{dir: *f.dir, vaultID: vaultID, purposes: f.purposes, log: present.Logger}
	return s, s.Close, nil
}

// Provider is a keys.Provider over a key set.
type Provider struct {
	dir      string
	vaultID  string
	purposes []keys.Purpose
	log      *slog.Logger
	opened   set.Keys
}

var _ keys.Provider = (*Provider)(nil)

// open opens every version of the keys this process may hold, the first time.
func (p *Provider) open(ctx context.Context) error {
	if p.opened != nil {
		return nil
	}
	kinds := make([]string, 0, len(p.purposes))
	for _, k := range p.purposes {
		kinds = append(kinds, string(k))
	}
	vault, got, err := set.OpenCurrent(ctx, p.log, p.dir, kinds...)
	if err != nil {
		return err
	}
	if p.vaultID != "" && vault != p.vaultID {
		got.Clear()
		return fmt.Errorf("the key set in %s is of vault %s, and this database is vault %s", p.dir, vault, p.vaultID)
	}
	p.opened = got
	return nil
}

// Fetch returns the newest version of a key.
func (p *Provider) Fetch(ctx context.Context, purpose keys.Purpose) (int, []byte, error) {
	if err := p.open(ctx); err != nil {
		return 0, nil, err
	}
	newest := 0
	for n := range p.opened {
		if n.Kind == string(purpose) {
			newest = max(newest, n.Version)
		}
	}
	if newest == 0 {
		return 0, nil, fmt.Errorf("the key set in %s has no %s", p.dir, purpose)
	}
	material, err := p.FetchVersion(ctx, purpose, newest)
	return newest, material, err
}

// FetchVersion returns one version of a key.
func (p *Provider) FetchVersion(ctx context.Context, purpose keys.Purpose, version int) ([]byte, error) {
	if err := p.open(ctx); err != nil {
		return nil, err
	}
	k := p.opened[set.Key{Kind: string(purpose), Version: version}]
	if k == nil {
		return nil, fmt.Errorf("the key set in %s has no %s v%d", p.dir, purpose, version)
	}
	return bytes.Clone(k), nil
}

// Versions are the versions of a key that a set has, oldest first, and none for the custody
// there was, which cannot say: there they are named.
func Versions(ctx context.Context, p keys.Provider, purpose keys.Purpose) ([]int, error) {
	s, ok := p.(*Provider)
	if !ok {
		return nil, nil
	}
	if err := s.open(ctx); err != nil {
		return nil, err
	}
	var out []int
	for n := range s.opened {
		if n.Kind == string(purpose) {
			out = append(out, n.Version)
		}
	}
	slices.Sort(out)
	return out, nil
}

// Close forgets the keys. What was fetched is the caller's.
func (p *Provider) Close() {
	p.opened.Clear()
	p.opened = nil
}

// Match compares what a set opened with the vault's keys as another custody has them:
// the same versions, no more and no fewer, with the same keys. It is the proof that the
// other copy may be destroyed: what a service opened when it started says nothing of
// the set as it is now.
func Match(present, sealed set.Keys) error {
	for n, k := range present {
		s := sealed[n]
		if s == nil {
			return fmt.Errorf("the key set has no %s", n)
		}
		if len(k) != keys.Size || subtle.ConstantTimeCompare(k, s) != 1 {
			return fmt.Errorf("%s in the key set is not the key it is compared with", n)
		}
	}
	for n := range sealed {
		if present[n] == nil {
			return fmt.Errorf("the key set has a %s that is compared with nothing", n)
		}
	}
	return nil
}
