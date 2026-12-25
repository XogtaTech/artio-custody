package main

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Each command that changes the keys is killed at every request it makes to a KMS, on
// either side, and each time the vault is what it was: the same set in use, that opens, and
// the command can be run again.
func TestAChangeIsKilledAtEveryRequest(t *testing.T) {
	e := newEstate(t)
	kms := []*transit{newTransit(), newTransit()}
	defer kms[0].Close()
	defer kms[1].Close()
	a, b := e.site("a", kms[0]), e.site("b", kms[1])
	e.init(a, newKey(), newKey())
	serve := func() {
		t.Helper()
		for _, err := range []error{e.hmacsvc(), e.vaultsvc(), e.tokenize()} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	serve()
	cards := []string{card(1), card(2), card(3)}
	want, err := e.ask(cards...)
	if err != nil {
		t.Fatal(err)
	}
	same := func(after string) {
		t.Helper()
		e.stop("tokenize", "vaultsvc", "hmacsvc")
		serve()
		got, err := e.ask(cards...)
		if err != nil || strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("after %s: %v, and they were %v: %v", after, got, want, err)
		}
		opened, err := e.open(got...)
		for i, tok := range got {
			if err != nil || opened[tok] != cards[i] {
				t.Fatalf("after %s: a token does not open to its card: %v", after, err)
			}
		}
	}

	killed := 0
	// attempt runs a command and kills it at its nth request, counted over both KMSs. It is
	// false once the command ended by itself.
	attempt := func(n int, command string, args []string) (out string, died bool) {
		t.Helper()
		cmd := program(t.Context(), filepath.Join(e.bin, "tok-keys"), append([]string{"set", command, "-base", e.base, "-dsn-file", e.path("dsn"), "-dev-allow-unreplicated", unprotected}, args...)...)
		var stdout, log bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &log
		asked := make(chan struct{}, 1000)
		for _, k := range kms {
			k.set(false, 0)
			k.mu.Lock()
			k.onAsk = func(int) {
				if asked <- struct{}{}; len(asked) == n {
					_ = cmd.Process.Kill()
				}
			}
			k.mu.Unlock()
		}
		err := cmd.Run()
		for _, k := range kms {
			k.mu.Lock()
			k.onAsk = nil
			k.mu.Unlock()
		}
		if err == nil {
			return strings.TrimSpace(stdout.String()), false
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.Exited() {
			t.Fatalf("%s, to be killed at request %d: %v\n%s", command, n, err, log.String())
		}
		killed++
		return "", true
	}
	// change kills a command everywhere, and then the activate of what it prepared.
	change := func(command string, args ...string) {
		t.Helper()
		before := e.must(e.keySet("digest"))
		untouched := func(what string) {
			t.Helper()
			if now := e.must(e.keySet("digest")); now != before {
				t.Fatalf("%s changed the set in use", what)
			}
			for _, kind := range []string{"k_index", "dek"} {
				if _, err := e.keySet("check", "-kind", kind); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
			}
		}
		prepared := ""
		for n := 1; ; n++ {
			out, died := attempt(n, command, args)
			if !died {
				prepared = out
				break
			}
			untouched(fmt.Sprintf("%s, killed at request %d,", command, n))
		}
		for n := 1; ; n++ {
			if _, died := attempt(n, "activate", []string{"-prepared", prepared}); !died {
				break
			}
			untouched(fmt.Sprintf("the activate of %s, killed at request %d,", command, n))
		}
		for n := 1; ; n++ {
			if _, died := attempt(n, "tidy", nil); !died {
				break
			}
		}
		same(command)
	}

	change("rewrap", "-custodian", a.custo)
	approval, err := e.approve(a, e.must(e.keySet("request-switch", b.target...)))
	if err != nil {
		t.Fatal(err)
	}
	change("switch", append([]string{"-approval", approval}, b.target...)...)
	both := []string{"-custodian", b.custo, "-previous-custodian", a.custo}
	change("add", append([]string{"-kind", "dek", "-kind", "k_index"}, both...)...)
	change("remove", "-key", "dek.2") // it was never in use
	change("back")
	approval, err = e.approve(a, e.must(e.keySet("request-switch", b.target...)))
	if err != nil {
		t.Fatal(err)
	}
	change("switch", append([]string{"-approval", approval}, b.target...)...)
	approval, err = e.approve(a, e.must(e.keySet("request-retire")))
	if err != nil {
		t.Fatal(err)
	}
	change("retire", "-approval", approval)
	kms[0].Close() // for good
	change("rewrap", "-custodian", b.custo)
	t.Logf("killed %d times", killed)
}

// rotate prove asks the running hmacsvc for k_index's values, and opens the DEK. It is no
// process that has both, also on a key set, which holds both.
func TestProveOpensTheDEKAlone(t *testing.T) {
	e := newEstate(t)
	kms := newTransit()
	defer kms.Close()
	e.init(e.site("a", kms), newKey(), newKey())
	for _, err := range []error{e.hmacsvc(), e.vaultsvc(), e.tokenize()} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.ask(card(1), card(2)); err != nil {
		t.Fatal(err)
	}
	kms.mu.Lock()
	kms.deny = "custody-index"
	kms.mu.Unlock()
	if out, err := e.rotate("prove", "-hmac-socket", e.path("h.sock")); err != nil || !strings.Contains(out, "2 of 2 cards") {
		t.Errorf("%v\n%s", err, out)
	}
	if _, err := e.rotate("smoke", "-k2-version", "1"); err == nil {
		t.Error("the KMS refused k_index, and smoke opened it")
	}
}
