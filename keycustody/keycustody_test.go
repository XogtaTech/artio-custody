package keycustody

import (
	"bytes"
	"context"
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
	"github.com/xogtatech/artio-keyring/kms/set"
)

// What a set is and how it changes is tested in artio-keyring's kms/set, and the
// services on one, with a real KMS, in deploy/testenv/kms.sh.

var ctx = context.Background()

func material(b byte) []byte { return bytes.Repeat([]byte{b}, keys.Size) }

func TestKeysByVersion(t *testing.T) {
	p := &Provider{opened: set.Keys{{Kind: "dek", Version: 2}: material(2), {Kind: "dek", Version: 10}: material(10)}}
	v, got, err := p.Fetch(ctx, keys.PurposeDEK)
	if err != nil || v != 10 || !bytes.Equal(got, material(10)) { // by number, not by name
		t.Errorf("newest: v%d, %v", v, err)
	}
	if _, err := p.FetchVersion(ctx, keys.PurposeDEK, 3); err == nil {
		t.Error("a version there is none of")
	}
	if _, _, err := p.Fetch(ctx, keys.PurposeIndex); err == nil {
		t.Error("a key there is none of")
	}
	got, err = p.FetchVersion(ctx, keys.PurposeDEK, 2)
	if err != nil {
		t.Fatal(err)
	}
	held := p.opened[set.Key{Kind: "dek", Version: 2}]
	p.Close()
	if !bytes.Equal(got, material(2)) || !bytes.Equal(held, make([]byte, keys.Size)) {
		t.Error("Close cleared what the caller has, or not what it kept")
	}
}

// The other copy is destroyed on this answer.
func TestMatch(t *testing.T) {
	good := func() set.Keys {
		return set.Keys{{Kind: "k_index", Version: 1}: material(1), {Kind: "dek", Version: 1}: material(2), {Kind: "dek", Version: 2}: material(3)}
	}
	if err := Match(good(), good()); err != nil {
		t.Error(err)
	}
	for what, change := range map[string]func(set.Keys){
		"another key":        func(s set.Keys) { s[set.Key{Kind: "dek", Version: 1}] = material(9) },
		"a key cut short":    func(s set.Keys) { s[set.Key{Kind: "dek", Version: 1}] = material(2)[:16] },
		"a version too few":  func(s set.Keys) { delete(s, set.Key{Kind: "k_index", Version: 1}) },
		"a version too many": func(s set.Keys) { s[set.Key{Kind: "dek", Version: 3}] = material(4) },
	} {
		s := good()
		change(s)
		if Match(good(), s) == nil || Match(s, good()) == nil {
			t.Errorf("%s: matched", what)
		}
	}
}

func TestTwoCustodiesAreRefused(t *testing.T) {
	parse := func(args ...string) *Flags {
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		fs.String("vault-addr", "", "")
		f := Register(fs, keys.PurposeIndex)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return f
	}
	if parse().Enabled() {
		t.Error("on by default")
	}
	present := keys.ProviderConfig{Logger: slog.New(slog.DiscardHandler)}
	if _, _, err := parse("-key-set", "/x", "-vault-addr", "https://v").Open(ctx, "", present); err == nil || !strings.Contains(err.Error(), "two custodies") {
		t.Errorf("err = %v", err)
	}
	p, done, err := parse("-key-set", t.TempDir()).Open(ctx, "", present)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if _, _, err := p.Fetch(ctx, keys.PurposeIndex); err == nil {
		t.Error("an empty directory is a key set")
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
				if seen++; rest != "/set" && rest != "/wrapped" {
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
