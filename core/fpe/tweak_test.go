package fpe

import (
	"bytes"
	"testing"
)

func TestTweakScopeSeparation(t *testing.T) {
	specs := []TweakSpec{
		{Scope: ScopeShared},
		{Scope: ScopeDataset, Dataset: "cards"},
		{Scope: ScopeDataset, Dataset: "loans"},
		{Scope: ScopeColumn, Dataset: "cards", Column: "phone"},
		{Scope: ScopeColumn, Dataset: "cards", Column: "sin"},
		{Scope: ScopeColumn, Dataset: "loans", Column: "phone"},
	}

	seen := map[string]string{}
	for _, s := range specs {
		tw, err := s.Tweak()
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		key := string(tw)
		if prev, dup := seen[key]; dup {
			t.Errorf("%s and %s derive the same tweak; scopes are not separated", prev, s)
		}
		seen[key] = s.String()
	}
}

// TestTweakDeterminism is what makes joins survive tokenization: the same spec
// must derive the same tweak in every process, on every host, on every run.
func TestTweakDeterminism(t *testing.T) {
	s := TweakSpec{Scope: ScopeColumn, Dataset: "cards", Column: "phone"}
	a, err := s.Tweak()
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Tweak()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Error("the same spec derived two different tweaks")
	}
}

// TestTweakNoConcatenationCollision covers the reason the derivation is
// length-delimited. Under naive concatenation, dataset "ab" + column "c" and
// dataset "a" + column "bc" produce the same input, which would silently merge
// two columns' token spaces — the exact linkage the scope exists to prevent.
func TestTweakNoConcatenationCollision(t *testing.T) {
	a, err := TweakSpec{Scope: ScopeColumn, Dataset: "ab", Column: "c"}.Tweak()
	if err != nil {
		t.Fatal(err)
	}
	b, err := TweakSpec{Scope: ScopeColumn, Dataset: "a", Column: "bc"}.Tweak()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Error("ambiguous field joining: two different scopes collided")
	}
}

func TestTweakRequiresNames(t *testing.T) {
	cases := []TweakSpec{
		{Scope: ScopeDataset},
		{Scope: ScopeColumn, Dataset: "cards"},
		{Scope: ScopeColumn, Column: "phone"},
		{Scope: "per-row"},
		{},
	}
	for _, s := range cases {
		if _, err := s.Tweak(); err == nil {
			t.Errorf("%#v: expected an error, got none", s)
		}
	}
}

func TestParseScope(t *testing.T) {
	for in, want := range map[string]Scope{
		"shared":   ScopeShared,
		"DATASET":  ScopeDataset,
		" column ": ScopeColumn,
	} {
		got, err := ParseScope(in)
		if err != nil {
			t.Errorf("ParseScope(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("ParseScope(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"", "global", "row", "none"} {
		if _, err := ParseScope(in); err == nil {
			t.Errorf("ParseScope(%q) should have failed", in)
		}
	}
}

// TestScopeChangesCiphertext is the end-to-end version of the property: the
// contract's tweak_scope must actually change what lands in the target.
func TestScopeChangesCiphertext(t *testing.T) {
	f, err := New(bytes.Repeat([]byte{9}, 32), 10)
	if err != nil {
		t.Fatal(err)
	}
	phone := digits(t, "4165550123")

	perColumn, _ := TweakSpec{Scope: ScopeColumn, Dataset: "cards", Column: "phone"}.Tweak()
	perDataset, _ := TweakSpec{Scope: ScopeDataset, Dataset: "cards"}.Tweak()

	a, err := f.Encrypt(perColumn, phone)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.Encrypt(perDataset, phone)
	if err != nil {
		t.Fatal(err)
	}
	if equal(a, b) {
		t.Error("column and dataset scope produced identical output")
	}
}
