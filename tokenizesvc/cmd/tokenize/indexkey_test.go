package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/pg"
)

// estate is hmacsvc, vaultsvc and tokenize as programs, on a database of their own:
// what is under test is what happens between processes, when one of them is started
// again and another goes on.
type estate struct {
	t     *testing.T
	dir   string
	bin   string
	dsn   string
	pool  *pgxpool.Pool
	http  string // where tokenize answers
	admin string // and where it says whether it is ready
	vault string
	up    map[string]*exec.Cmd
}

const (
	k1  = "1111111111111111111111111111111111111111111111111111111111111111"
	k2  = "2222222222222222222222222222222222222222222222222222222222222222"
	dek = "3333333333333333333333333333333333333333333333333333333333333333"
)

func newEstate(t *testing.T) *estate {
	t.Helper()
	dsn := os.Getenv("TOKENIZATION_TEST_DSN")
	if dsn == "" {
		t.Skip("TOKENIZATION_TEST_DSN not set; run `make db-up`")
	}
	// Short: the path of a unix socket has a limit of about a hundred bytes.
	dir, err := os.MkdirTemp("", "tok")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	e := &estate{t: t, dir: dir, bin: t.TempDir(), up: map[string]*exec.Cmd{}}
	t.Cleanup(func() {
		for name := range e.up {
			e.stop(name)
		}
	})

	schema := fmt.Sprintf("indexkey_%d", time.Now().UnixNano())
	admin, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
		admin.Close()
	})
	if _, err := admin.Exec(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	e.dsn = dsn + sep + "search_path=" + schema
	if e.pool, err = pgxpool.New(t.Context(), e.dsn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.pool.Close)
	for _, suffix := range []string{"", "_v2"} {
		if _, err := e.pool.Exec(t.Context(), pg.Schema(pg.Config{Partitions: 8, Suffix: suffix})); err != nil {
			t.Fatal(err)
		}
	}

	for name, pkg := range map[string]string{"hmacsvc": "hmacsvc", "vaultsvc": "vaultsvc", "tokenize": "tokenizesvc", "shardinit": "core", "rotate": "rotatesvc"} {
		// From the workspace, as a program of another service is no part of this module (ci/standalone.sh has GOWORK=off).
		build := program("go", "build", "-o", filepath.Join(e.bin, name), "github.com/xogtatech/artio-custody/"+pkg+"/cmd/"+name)
		build.Env = append(os.Environ(), "GOWORK=")
		out, err := build.CombinedOutput()
		if err != nil {
			t.Fatalf("building %s: %v\n%s", name, err, out)
		}
	}
	e.file("dsn", e.dsn)
	e.file("credential", "tokenize-service-store-credential-01")
	e.file("principals", `{"tokenize-service-store-credential-01": {"Name": "tokenize-svc", "Capabilities": ["vault:store"], "MaxRows": 100000}}`)
	e.keys("k_index:1:"+k1, "dek:1:"+dek)
	if err := os.Mkdir(filepath.Join(dir, "shards"), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := program(filepath.Join(e.bin, "shardinit"), "-dir", filepath.Join(dir, "shards"), "-partitions", "8").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return e
}

// program is a command of this repository's own, or the go tool: the test names them all.
func program(name string, args ...string) *exec.Cmd {
	return exec.Command(name, args...) // #nosec G204 // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test only: the programs it has just built, by names written here
}

func (e *estate) file(name, content string) string {
	e.t.Helper()
	path := filepath.Join(e.dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return path
}

// keys is the custody the services read: what is added to it is there for whoever
// starts next, as a new version in Vault's KV is.
func (e *estate) keys(lines ...string) { e.file("keys", strings.Join(lines, "\n")+"\n") }

func (e *estate) start(name, until string, args ...string) {
	e.t.Helper()
	log, err := os.Create(filepath.Join(e.dir, name+".log"))
	if err != nil {
		e.t.Fatal(err)
	}
	defer log.Close()
	if name != "tokenize" { // which holds no key
		args = append(args, "-dev-allow-unprotected-memory")
	}
	cmd := program(filepath.Join(e.bin, name), args...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.up[name] = cmd
	for range 200 {
		if b, _ := os.ReadFile(log.Name()); bytes.Contains(b, []byte(until)) {
			return
		} else if bytes.Contains(b, []byte("RLIMIT_MEMLOCK")) && os.Getenv("TOKENIZATION_TEST_PROGRAMS") == "" {
			// As it should be: a program that holds a key does not run where it cannot lock it.
			e.t.Skipf("%s may not lock its memory here, and refuses to hold a key; `make test-rotation-stops` runs this where it may", name)
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatalf("%s did not start:\n%s", name, e.log(name))
}

func (e *estate) log(name string) string {
	b, _ := os.ReadFile(filepath.Join(e.dir, name+".log"))
	return string(b)
}

func (e *estate) stop(name string) {
	if cmd := e.up[name]; cmd != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		delete(e.up, name)
	}
}

func (e *estate) hmacsvc(args ...string) {
	e.t.Helper()
	e.stop("hmacsvc")
	e.start("hmacsvc", "hmac service listening", append([]string{"-socket", filepath.Join(e.dir, "h.sock"), "-key-file", filepath.Join(e.dir, "keys")}, args...)...)
}

func (e *estate) vaultsvc() {
	e.t.Helper()
	addr := freeAddr(e.t)
	e.start("vaultsvc", "vault service listening", "-addr", addr, "-dsn-file", filepath.Join(e.dir, "dsn"), "-key-file", filepath.Join(e.dir, "keys"),
		"-principals", filepath.Join(e.dir, "principals"), "-dev-allow-plaintext")
	e.vault = "http://" + addr
}

func (e *estate) ready() (status int, said string) {
	e.t.Helper()
	resp, err := http.Get(e.admin + "/ready")
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// flags are tokenize's, for addresses that are free.
func (e *estate) flags() []string {
	e.t.Helper()
	addr, admin := freeAddr(e.t), freeAddr(e.t)
	e.http, e.admin = "http://"+addr, "http://"+admin
	return []string{"-addr", addr, "-admin-addr", admin, "-dsn-file", filepath.Join(e.dir, "dsn"),
		"-hmac-socket", filepath.Join(e.dir, "h.sock"), "-hmac-conns", "3", "-shard-dir", filepath.Join(e.dir, "shards"), "-partitions", "8",
		"-vault-endpoint", e.vault, "-vault-credential-file", filepath.Join(e.dir, "credential"), "-allow-loopback-http",
		"-dev-allow-plaintext", "-dev-allow-unreplicated"}
}

func (e *estate) tokenize(args ...string) {
	e.t.Helper()
	e.start("tokenize", "tokenize service listening", append(e.flags(), args...)...)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// ask posts cards to one of the ways in, and is the tokens or the status.
func (e *estate) ask(path string, cards ...string) (tokens []string, status int) {
	e.t.Helper()
	body, _ := json.Marshal(map[string]any{"pans": cards})
	resp, err := http.Post(e.http+path, "application/json", bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out struct{ Tokens []*string }
	_ = json.Unmarshal(raw, &out)
	for _, tok := range out.Tokens {
		if tok == nil {
			tokens = append(tokens, "(unknown)")
			continue
		}
		tokens = append(tokens, *tok)
	}
	return tokens, resp.StatusCode
}

func (e *estate) rows(table string) (n int) {
	e.t.Helper()
	if err := e.pool.QueryRow(e.t.Context(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// One card has one token. A k_index that is not the one the index was built with makes
// every known card look new, so nothing may be answered with it, however it came to be
// what hmacsvc has while this service runs.
func TestAnHMACServiceStartedAgainWithAnotherKeyGivesNoSecondToken(t *testing.T) {
	cards := []string{"4000000000000002", "4000000000000010", "4000000000000028"}
	for _, c := range []struct {
		name string
		// tokenize and hmacsvc as they run before, and hmacsvc as it is started again.
		tokenize, before, after []string
		// number1 is the key that has the live one's number then, if it is another.
		number1 string
		// has is whether it has the live key then, whichever it calls its own: it answers.
		has bool
	}{
		// A rotation begins by writing the next k_index where the first one is. "The
		// newest" is then another key for whoever starts.
		{name: "the newest, once the next version is written"},
		{name: "a version that is not the live one", before: []string{"-key-version", "1"}, after: []string{"-key-version", "2"}},
		{name: "in a rotation, without its flags",
			tokenize: []string{"-key-version", "1", "-dual-write-table", "pan_index_v2", "-dual-write-key-version", "2"},
			before:   []string{"-key-version", "1", "-dual-write-versions", "2"},
			after:    []string{"-dual-write-versions", "1"}, has: true},
		{name: "another key of the same number", after: []string{"-key-version", "1"}, number1: strings.Repeat("7", 64)},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEstate(t)
			if c.tokenize != nil {
				e.keys("k_index:1:"+k1, "k_index:2:"+k2, "dek:1:"+dek)
			}
			e.hmacsvc(c.before...)
			e.vaultsvc()
			e.tokenize(c.tokenize...)
			want, status := e.ask("/v1/tokenize", cards...)
			if status != http.StatusOK || len(want) != len(cards) {
				t.Fatalf("%d %v\n%s", status, want, e.log("tokenize"))
			}
			before := e.rows("pan_index")

			first := k1
			if c.number1 != "" {
				first = c.number1
			}
			e.keys("k_index:1:"+first, "k_index:2:"+k2, "dek:1:"+dek)
			e.hmacsvc(c.after...)
			for _, path := range []string{"/v1/tokenize", "/v1/batch/tokenize", "/v1/lookup"} {
				for range 4 { // more than there are connections
					got, status := e.ask(path, cards...)
					if status == http.StatusOK && !slices.Equal(got, want) {
						t.Fatalf("%s: the cards had the tokens %v, and now %v", path, want, got)
					}
					if (status == http.StatusOK) != c.has {
						t.Errorf("%s: %d", path, status)
					}
				}
			}
			if n := e.rows("pan_index"); n != before {
				t.Errorf("%d rows in the index, and there were %d", n, before)
			}

			// It says so. When hmacsvc has the live key again this service goes on by itself,
			// unless it was told another key was the live one: which of the two is right is
			// then for whoever starts it to have settled.
			for range 2 {
				if status, said := e.ready(); (status == http.StatusOK) != c.has || !strings.Contains(said, "k_index") {
					t.Errorf("ready: %d %s", status, said)
				}
				if c.number1 == "" {
					break
				}
				e.keys("k_index:1:"+k1, "k_index:2:"+k2, "dek:1:"+dek)
				e.hmacsvc("-key-version", "1", "-dual-write-versions", "2")
				if got, status := e.ask("/v1/tokenize", cards...); status == http.StatusOK {
					t.Errorf("answered %v before it was started again", got)
				}
			}
			if c.number1 != "" {
				if !strings.Contains(e.log("tokenize"), "started again with another k_index") {
					t.Errorf("the log does not say why:\n%s", e.log("tokenize"))
				}
				e.stop("tokenize")
				e.tokenize(c.tokenize...)
			}
			e.hmacsvc("-key-version", "1", "-dual-write-versions", "2")
			if status, said := e.ready(); status != http.StatusOK {
				t.Errorf("ready: %d %s", status, said)
			}
			got, status := e.ask("/v1/tokenize", cards...)
			if status != http.StatusOK || !slices.Equal(got, want) {
				t.Errorf("with the right key again: %d, %v and not %v\n%s", status, got, want, e.log("tokenize"))
			}
		})
	}
}

// The other key of a rotation: the generation being built is written with it, and a
// wrong one would be swapped in later.
func TestAnotherNextKeyUnderTheSameVersionIsRefused(t *testing.T) {
	e := newEstate(t)
	e.keys("k_index:1:"+k1, "k_index:2:"+k2, "dek:1:"+dek)
	e.hmacsvc("-key-version", "1", "-dual-write-versions", "2")
	e.vaultsvc()
	e.tokenize("-key-version", "1", "-dual-write-table", "pan_index_v2", "-dual-write-key-version", "2")
	if _, status := e.ask("/v1/tokenize", "4000000000000002"); status != http.StatusOK {
		t.Fatalf("%d\n%s", status, e.log("tokenize"))
	}
	e.keys("k_index:1:"+k1, "k_index:2:"+strings.Repeat("4", 64), "dek:1:"+dek)
	e.hmacsvc("-key-version", "1", "-dual-write-versions", "2")
	if got, status := e.ask("/v1/tokenize", "4000000000000010"); status == http.StatusOK {
		t.Errorf("answered %v", got)
	}
	if a, b := e.rows("pan_index"), e.rows("pan_index_v2"); a != 1 || b != 1 {
		t.Errorf("%d and %d rows, and there was one", a, b)
	}
}

// A restart with the same key is nothing: with one version there, and with the next one
// written when the live one is named, which is how a rotation has to begin.
func TestAnHMACServiceStartedAgainWithTheSameKeyIsNothing(t *testing.T) {
	for name, args := range map[string][]string{"one version": nil, "the live one named": {"-key-version", "1"}} {
		t.Run(name, func(t *testing.T) {
			e := newEstate(t)
			e.hmacsvc(args...)
			e.vaultsvc()
			e.tokenize()
			want, _ := e.ask("/v1/tokenize", "4000000000000002")
			if args != nil {
				e.keys("k_index:1:"+k1, "k_index:2:"+k2, "dek:1:"+dek)
			}
			for range 3 {
				e.hmacsvc(args...)
				for range 4 {
					if got, status := e.ask("/v1/tokenize", "4000000000000002"); status != http.StatusOK || !slices.Equal(got, want) {
						t.Fatalf("%d, %v and not %v\n%s", status, got, want, e.log("tokenize"))
					}
				}
			}
		})
	}
}

// An installed vault has cards and no check, as one that was dumped and restored has. It
// goes on once rotate prove has compared the key of the running hmacsvc with cards, with
// the DEK's custody alone, and on the wrong key it does neither.
func TestAnInstalledVaultIsProvedAndGoesOn(t *testing.T) {
	e := newEstate(t)
	e.keys("k_index:1:"+k1, "k_index:2:"+k2, "dek:1:"+dek)
	e.hmacsvc("-key-version", "1")
	e.vaultsvc()
	e.tokenize()
	cards := []string{"4000000000000002", "4000000000000010", "4000000000000028"}
	want, _ := e.ask("/v1/tokenize", cards...)
	e.stop("tokenize")
	if _, err := e.pool.Exec(t.Context(), "TRUNCATE index_key_check"); err != nil {
		t.Fatal(err)
	}
	refused := func(why string) {
		t.Helper()
		out, err := program(filepath.Join(e.bin, "tokenize"), e.flags()...).CombinedOutput()
		if err == nil || !strings.Contains(string(out), why) {
			t.Fatalf("err = %v, want %q\n%s", err, why, out)
		}
	}
	prove := func(also ...string) (string, error) {
		out, err := program(filepath.Join(e.bin, "rotate"), append([]string{"prove", "-dev-allow-unreplicated", "-dsn-file", filepath.Join(e.dir, "dsn"), "-partitions", "8",
			"-key-file", e.file("dek-alone", "dek:1:"+dek+"\n"), "-hmac-socket", filepath.Join(e.dir, "h.sock"), "-dev-allow-unprotected-memory"}, also...)...).CombinedOutput()
		return string(out), err
	}

	e.hmacsvc("-key-version", "2")
	refused("rotate prove")
	if out, err := prove(); err == nil || !strings.Contains(out, "none of 3 cards") {
		t.Errorf("the wrong key: %v\n%s", err, out)
	}
	// One line for each of the three, none of which has a row under this key.
	if out, err := prove("-all", "-misplaced"); err == nil || strings.Count(out, ",,,\n") != 3 || !strings.Contains(out, "3 of 3 rows were written under another k_index") {
		t.Errorf("every card on the wrong key: %v\n%s", err, out)
	}
	refused("rotate prove")

	e.hmacsvc("-key-version", "1")
	refused("rotate prove")
	if out, err := prove("-all"); err != nil || !strings.Contains(out, "every one of 3 cards") {
		t.Errorf("every card: %v\n%s", err, out)
	}
	if out, err := prove(); err != nil || !strings.Contains(out, "3 cards") {
		t.Fatalf("%v\n%s", err, out)
	}
	e.tokenize()
	if got, status := e.ask("/v1/tokenize", cards...); status != http.StatusOK || !slices.Equal(got, want) {
		t.Errorf("%d, %v and not %v", status, got, want)
	}
	e.stop("tokenize")
	e.hmacsvc("-key-version", "2")
	refused("does not have the k_index version asked for")
}
