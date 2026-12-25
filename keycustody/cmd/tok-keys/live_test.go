package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// liveKMS is a real KMS, started and stopped by artio-keyring's module kms, whose testenv
// has a script for each that defines the same functions.
type liveKMS struct {
	t    *testing.T
	dir  string // the scripts
	work string // what it writes: identities, a certificate
	name string // its script
	side string
	port string
}

// cmd is one of the script's functions, or "var" and one of its variables, to print.
func (k *liveKMS) cmd(ctx context.Context, args ...string) *exec.Cmd {
	cmd := program(ctx, "bash", append([]string{"-c", `set -euo pipefail
umask 077
die() { echo "FAIL $*" >&2; exit 1; }
KMS_KEYS=(custody-index custody-dek custody-approver)
KMS_GRANTS=("custodian custody-index create" "custodian custody-dek create" "hmac custody-index open" "vault custody-dek open"
  "approver custody-approver create" "approver custody-approver open")
. "$1"; shift
if [ "$1" = var ]; then printf '%s\n' "${!2}"; else "$@"; fi`, "bash", filepath.Join(k.dir, k.name+".sh")}, args...)...)
	cmd.Dir = filepath.Dir(k.work) // where "kms" is the module: a simulated cloud is built from it
	cmd.Env = append(os.Environ(), "W="+k.work, "VAULT=artio-custody-switch-"+k.side, "LOCALKMS=artio-custody-switch-"+k.side+"-aws", "VAULT_PORT="+k.port)
	return cmd
}

func (k *liveKMS) run(args ...string) string {
	k.t.Helper()
	// Into a file: a simulated cloud goes on running with what it was given, and a pipe would
	// be waited for until that ends.
	said := filepath.Join(k.work, "said")
	f, err := os.Create(said)
	if err != nil {
		k.t.Fatal(err)
	}
	defer f.Close()
	cmd := k.cmd(k.t.Context(), args...)
	cmd.Stdout, cmd.Stderr = f, f
	err = cmd.Run()
	out, _ := os.ReadFile(said)
	if err != nil {
		k.t.Fatalf("%s %v: %v\n%s", k.name, args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (k *liveKMS) site(e *estate) *site {
	k.t.Helper()
	files := map[string]string{"k_index": "hmac", "dek": "vault", "custodian": "custodian", "approver": "approver"}
	return e.siteOf(k.side, k.run("var", "KMS_NAME"), func(who string) string {
		b, err := os.ReadFile(filepath.Join(k.work, files[who]+".env"))
		if err != nil {
			k.t.Fatal(err)
		}
		return string(b)
	}, func(key string) string { return k.run("kms_name", key) })
}

// A vault moves between two real KMSs, or clouds as artio-keyring simulates them, both ways, with every card read back at each step:
//
//	make dr-up test-kms-switch                          # two Vaults
//	make dr-up test-kms-switch FROM=vault TO=ranger-kms
//	make dr-up test-kms-switch FROM=gcp-kms TO=azure-keyvault
func TestLiveSwitch(t *testing.T) {
	from, to, dir := os.Getenv("TOKENIZATION_KMS_FROM"), os.Getenv("TOKENIZATION_KMS_TO"), os.Getenv("TOKENIZATION_KMS_TESTENV")
	if from == "" {
		t.Skip("TOKENIZATION_KMS_FROM is not set; run `make test-kms-switch`")
	}
	e := newEstate(t)
	if err := os.Symlink(filepath.Dir(dir), e.path("kms")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTIO_ALLOW_LOOPBACK_HTTP", "1") // a simulated cloud answers on this machine
	var kms []*liveKMS
	for i, name := range []string{from, to} {
		k := &liveKMS{t: t, dir: dir, work: filepath.Join(e.dir, fmt.Sprint("kms", i)), name: name, side: string(rune('a' + i)), port: fmt.Sprint(18594 + i)}
		if err := os.Mkdir(k.work, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = k.cmd(context.Background(), "kms_stop").Run() })
		k.run("kms_start")
		kms = append(kms, k)
	}
	a, b := kms[0].site(e), kms[1].site(e)
	do := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var cards, tokens []string
	readBack := func(step string, vaultsvc ...string) {
		t.Helper()
		e.stop("tokenize", "vaultsvc", "hmacsvc")
		do(e.hmacsvc())
		do(e.vaultsvc(vaultsvc...))
		do(e.tokenize())
		cards = append(cards, card(len(cards)+1), card(len(cards)+2))
		got, err := e.ask(cards...)
		do(err)
		for i, tok := range tokens {
			if got[i] != tok {
				t.Fatalf("%s: a card had the token %s, and has %s", step, tok, got[i])
			}
		}
		tokens = got
		opened, err := e.open(tokens...)
		do(err)
		for i, tok := range tokens {
			if opened[tok] != cards[i] {
				t.Fatalf("%s: a token does not open to its card", step)
			}
		}
		t.Logf("%s: %d cards have their tokens and open", step, len(cards))
	}
	move := func(by, there *site) {
		t.Helper()
		request := e.must(e.keySet("request-switch", there.target...))
		if _, err := e.approve(there, request); err == nil {
			t.Fatal("the approver of the KMS it moves to signed the request")
		}
		approval, err := e.approve(by, request)
		do(err)
		do(e.change("switch", append([]string{"-approval", approval}, there.target...)...))
	}

	e.init(a, newKey(), newKey())
	readBack("on " + from)
	move(a, b)
	readBack("moved to " + to)
	both := []string{"-custodian", b.custo, "-previous-custodian", a.custo}
	do(e.change("add", append([]string{"-kind", "dek"}, both...)...))
	readBack("a new DEK under both, unused")
	if _, err := e.run("vaultsvc", "-dsn-file", e.path("dsn"), "-key-set", e.set(), "-current-dek", "2", "-rotate-dek", "-rotate-operator", "test", "-dev-allow-unreplicated", unprotected); err != nil {
		t.Fatal(err)
	}
	readBack("rotated to it")
	kms[1].run("kms_pause")
	do(e.change("back"))
	readBack("back, with " + to + " not answering")
	kms[1].run("kms_resume")
	move(a, b)
	readBack("moved again")
	approval, err := e.approve(a, e.must(e.keySet("request-retire")))
	do(err)
	do(e.change("retire", "-approval", approval))
	kms[0].run("kms_stop")
	readBack("retired " + from + ", which is gone")
	do(e.change("remove", "-key", "dek.1"))
	kms[1].run("kms_rollover", "custody-dek")
	do(e.change("rewrap", "-custodian", b.custo))
	readBack("wrapped again, and without the old DEK")
	for _, kind := range []string{"k_index", "dek"} {
		t.Log(e.must(e.keySet("check", "-kind", kind)))
	}
}
