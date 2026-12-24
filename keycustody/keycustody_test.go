package keycustody

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-keyring/kms/kmstest"
	"github.com/xogtatech/artio-keyring/kms/wrapped"
)

const (
	vaultA = "11111111-2222-3333-4444-555555555555"
	vaultB = "66666666-7777-8888-9999-000000000000"
)

var (
	ctx = context.Background()
	one = bytes.Repeat([]byte{1}, keys.Size)
	two = bytes.Repeat([]byte{2}, keys.Size)
)

func provider(t *testing.T, vaultID string) (*Provider, *kmstest.Memory) {
	t.Helper()
	m := &kmstest.Memory{}
	return &Provider{dir: t.TempDir(), vaultID: vaultID, keeper: &wrapped.Keeper{Provider: m, Name: "memory",
		Log: slog.New(slog.DiscardHandler), Keys: map[string]string{"k_index": "kms/index", "dek": "kms/dek"}}}, m
}

func store(t *testing.T, p *Provider, purpose keys.Purpose, version int, material []byte) string {
	t.Helper()
	path, err := p.Store(ctx, purpose, version, bytes.Clone(material))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestKeysComeBackByVersion(t *testing.T) {
	p, _ := provider(t, vaultA)
	path := store(t, p, keys.PurposeDEK, 1, one)
	store(t, p, keys.PurposeDEK, 10, two) // newest by number, not by name
	store(t, p, keys.PurposeIndex, 11, one)
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o400 {
		t.Errorf("%v, mode %v, want 0400", err, fi.Mode())
	}
	if raw, _ := os.ReadFile(path); bytes.Contains(raw, one) {
		t.Error("the file holds the key")
	}
	v, got, err := p.Fetch(ctx, keys.PurposeDEK)
	if err != nil || v != 10 || !bytes.Equal(got, two) {
		t.Errorf("newest: v%d, %v", v, err)
	}
	if got, err := p.FetchVersion(ctx, keys.PurposeDEK, 1); err != nil || !bytes.Equal(got, one) {
		t.Errorf("v1: %v", err)
	}
	if _, err := p.FetchVersion(ctx, keys.PurposeDEK, 2); err == nil {
		t.Error("a version there is no file for")
	}
	if _, err := p.Store(ctx, keys.PurposeDEK, 1, two); err == nil {
		t.Error("replaced a version, which names one key for ever")
	}
}

// The other copy is destroyed on this answer.
func TestMatch(t *testing.T) {
	p, _ := provider(t, vaultA)
	path := store(t, p, keys.PurposeDEK, 1, one)
	store(t, p, keys.PurposeDEK, 2, two)
	if err := p.Match(ctx, keys.PurposeDEK, 1, bytes.Clone(one)); err != nil {
		t.Fatal(err)
	}
	refuse := func(what string, version int, material []byte) {
		t.Helper()
		if err := p.Match(ctx, keys.PurposeDEK, version, bytes.Clone(material)); err == nil {
			t.Errorf("%s: matched", what)
		}
	}
	refuse("another key", 2, one)
	refuse("a version that was not wrapped", 3, one)
	refuse("a key cut short", 1, one[:16])
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	refuse("a file that is gone", 1, one)
	if err := os.WriteFile(path, []byte("garbage"), 0o400); err != nil {
		t.Fatal(err)
	}
	refuse("a file that is garbage", 1, one)
}

func TestSwappedFilesAreRefused(t *testing.T) {
	p, m := provider(t, vaultA)
	m.IgnoresAAD = true                             // nothing may rest on the KMS checking
	p.keeper.Keys["k_index"] = p.keeper.Keys["dek"] // nor on two KMS keys
	store(t, p, keys.PurposeDEK, 1, one)
	form, err := os.ReadFile(filepath.Join(p.dir, "dek.1"))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.SplitN(strings.TrimSpace(string(form)), ".", 6)
	for _, c := range []struct {
		purpose keys.Purpose
		version int
	}{{keys.PurposeDEK, 2}, {keys.PurposeIndex, 1}} {
		for what, content := range map[string]string{
			"copied":    string(form),
			"relabeled": strings.Join([]string{f[0], string(c.purpose), strconv.Itoa(c.version), f[3], f[4], f[5]}, "."),
		} {
			path := filepath.Join(p.dir, FileName(c.purpose, c.version))
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := p.FetchVersion(ctx, c.purpose, c.version); !errors.Is(err, wrapped.ErrBinding) || got != nil {
				t.Errorf("dek.1 %s to %s: err = %v", what, FileName(c.purpose, c.version), err)
			}
		}
	}
	p.vaultID = vaultB
	if _, err := p.FetchVersion(ctx, keys.PurposeDEK, 1); !errors.Is(err, wrapped.ErrBinding) {
		t.Errorf("another vault: err = %v", err)
	}
}

func TestAKeyInTheClearAndALooseFileAreRefused(t *testing.T) {
	p, m := provider(t, vaultA)
	const clear = "0101010101010101010101010101010101010101010101010101010101010101"
	path := filepath.Join(p.dir, "dek.1")
	if err := os.WriteFile(path, []byte(clear), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.FetchVersion(ctx, keys.PurposeDEK, 1); !errors.Is(err, wrapped.ErrNotWrapped) || strings.Contains(err.Error(), clear) {
		t.Errorf("err = %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.FetchVersion(ctx, keys.PurposeDEK, 1); !errors.Is(err, keys.ErrSecretFilePermissions) {
		t.Errorf("err = %v", err)
	}
	if m.Requests != 0 {
		t.Error("the KMS was asked")
	}
}

func TestRewrapIsTheSameKey(t *testing.T) {
	p, _ := provider(t, vaultA)
	path := store(t, p, keys.PurposeDEK, 1, one)
	before, _ := os.ReadFile(path)
	if _, err := p.Rewrap(ctx, keys.PurposeDEK, 1); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if bytes.Equal(before, after) {
		t.Error("the same wrapped form")
	}
	if got, err := p.FetchVersion(ctx, keys.PurposeDEK, 1); err != nil || !bytes.Equal(got, one) {
		t.Error(err)
	}
}

func TestSettings(t *testing.T) {
	kmstest.ClearEnv(t)
	t.Setenv("VAULT_ADDR", "https://vault.example:8200")
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("tok"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VAULT_TOKEN_FILE", token)
	parse := func(args ...string) *Flags {
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		fs.String("vault-addr", "", "")
		f := Register(fs, keys.PurposeIndex, keys.PurposeDEK)
		f.RegisterVaultID()
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return f
	}
	good := []string{"-key-custody", "vault-transit", "-wrapped-keys", "/x", "-vault-id", vaultA, "-kms-key-index", "transit/a", "-kms-key-dek", "transit/b"}
	if _, err := parse(good...).Provider("", true, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if parse().Enabled() {
		t.Error("on by default")
	}
	without := func(name string) []string {
		var out []string
		for i := 0; i < len(good); i += 2 {
			if good[i] != name {
				out = append(out, good[i], good[i+1])
			}
		}
		return out
	}
	for want, args := range map[string][]string{
		"-vault-id":                      without("-vault-id"),
		"-wrapped-keys":                  without("-wrapped-keys"),
		"-kms-key-dek":                   without("-kms-key-dek"),
		"two custodies":                  append([]string{"-vault-addr", "https://v"}, good...),
		"wraps both k_index and the DEK": append(without("-kms-key-dek"), "-kms-key-dek", "transit/a"),
		"unknown KMS":                    append(without("-key-custody"), "-key-custody", "hsm"),
	} {
		if _, err := parse(args...).Provider("", true, slog.Default()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to say %q", err, want)
		}
	}
	t.Setenv("VAULT_TOKEN_FILE", "")
	t.Setenv("VAULT_TOKEN", "tok")
	if _, err := parse(good...).Provider("", true, slog.Default()); !errors.Is(err, keys.ErrSecretInline) {
		t.Errorf("an inline KMS credential: err = %v", err)
	}
}

// Which KMS it is stays in package kms/open, as artio-keyring's own boundary
// test holds for its packages: nothing here imports a provider or names one.
func TestNothingHereKnowsTheKMS(t *testing.T) {
	seen := 0
	err := filepath.WalkDir("..", func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), ".") && d.Name() != ".." {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, i := range f.Imports {
			path, _ := strconv.Unquote(i.Path.Value)
			if rest, ok := strings.CutPrefix(path, "github.com/xogtatech/artio-keyring/kms"); ok {
				if seen++; rest != "/open" && rest != "/wrapped" {
					t.Errorf("%s imports %s", file, path)
				}
			}
		}
		src, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		for _, name := range []string{`"vault-transit"`, `"ranger-kms"`, `"aws-kms"`} {
			if bytes.Contains(src, []byte(name)) {
				t.Errorf("%s names %s", file, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen == 0 {
		t.Error("found nothing that uses the KMS")
	}
}
