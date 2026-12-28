package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/pg"
)

// transit is a simulated HashiCorp Vault Transit: enough of it for the services and tools
// to run on, as programs. The tests in artio-keyring hold the provider to the real one.
type transit struct {
	*httptest.Server
	mu    sync.Mutex
	keys  map[string]cipher.AEAD
	asked int
	down  bool
	stop  int // it dies when it has been asked this often, unless zero
	onAsk func(n int)
	deny  string // a key it lets nobody use
}

func newTransit() *transit {
	k := &transit{keys: map[string]cipher.AEAD{}}
	k.Server = httptest.NewTLSServer(k)
	return k
}

func (k *transit) set(down bool, stop int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.down, k.stop, k.asked = down, stop, 0
}

func (k *transit) requests() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.asked
}

// key is one of the KMS's keys, made when it is first named. The caller holds mu.
func (k *transit) key(name string) cipher.AEAD {
	if k.keys[name] == nil {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw)
		block, _ := aes.NewCipher(raw)
		k.keys[name], _ = cipher.NewGCM(block)
	}
	return k.keys[name]
}

func (k *transit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.asked++
	if k.onAsk != nil {
		k.onAsk(k.asked)
	}
	if k.down || (k.stop > 0 && k.asked >= k.stop) {
		k.down = true
		panic(http.ErrAbortHandler)
	}
	var in struct {
		Plaintext  []byte `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
		AAD        []byte `json:"associated_data"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	what, name := path.Split(strings.TrimPrefix(r.URL.Path, "/v1/transit/"))
	if name == k.deny {
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
		return
	}
	aead, out := k.key(name), map[string]any{}
	switch what {
	case "encrypt/":
		nonce := make([]byte, aead.NonceSize())
		_, _ = rand.Read(nonce)
		out["ciphertext"] = "vault:v1:" + base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, in.Plaintext, in.AAD))
	case "decrypt/":
		raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(in.Ciphertext, "vault:v1:"))
		if len(raw) < aead.NonceSize() {
			http.Error(w, `{"errors":["no ciphertext"]}`, http.StatusBadRequest)
			return
		}
		plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], in.AAD)
		if err != nil {
			http.Error(w, `{"errors":["cannot decrypt"]}`, http.StatusBadRequest)
			return
		}
		out["plaintext"] = plain
	default:
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"request_id": "simulated", "data": out})
}

// site is a KMS with its approver, and the directories that name it.
type site struct {
	target   []string // the flags of a move to it
	approver []string // and of its approver
	custo    string
}

// estate is a vault: the programs, a database of its own, and its key directory.
type estate struct {
	t     testing.TB
	dir   string
	bin   string
	base  string
	admin *pgxpool.Pool
	db    string // the database in use
	dbs   int
	up    map[string]*exec.Cmd
	tok   string
	vault string
	ready string
	gate  bool // with the check of the standby, which one database alone has not
}

const partitions = 4

var programs struct {
	once sync.Once
	dir  string
	err  error
}

// built builds the programs once.
func built(t testing.TB) string {
	programs.once.Do(func() {
		if programs.dir, programs.err = os.MkdirTemp("", "tokbin"); programs.err != nil {
			return
		}
		for name, pkg := range map[string]string{"hmacsvc": "hmacsvc", "vaultsvc": "vaultsvc", "tokenize": "tokenizesvc", "shardinit": "core", "rotate": "rotatesvc", "tok-keys": "keycustody"} {
			// From the workspace, as a program of another service is no part of this module (ci/standalone.sh has GOWORK=off).
			build := program(context.Background(), "go", "build", "-o", filepath.Join(programs.dir, name), "github.com/xogtatech/artio-custody/"+pkg+"/cmd/"+name)
			build.Env = append(os.Environ(), "GOWORK=")
			out, err := build.CombinedOutput()
			if err != nil {
				programs.err = fmt.Errorf("building %s: %w\n%s", name, err, out)
			}
		}
	})
	if programs.err != nil {
		t.Fatal(programs.err)
	}
	return programs.dir
}

func TestMain(m *testing.M) {
	code := m.Run()
	if programs.dir != "" {
		_ = os.RemoveAll(programs.dir)
	}
	os.Exit(code)
}

// program is a command of this repository's own, or the go tool: the tests name them all.
func program(ctx context.Context, name string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, name, args...) // #nosec G204 // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test only: the programs it has just built, by names written here
}

// testDSN is TOKENIZATION_TEST_DSN with another database.
func testDSN(t testing.TB, db string) string {
	dsn := os.Getenv("TOKENIZATION_TEST_DSN")
	if dsn == "" {
		t.Skip("TOKENIZATION_TEST_DSN not set; run `make db-up`")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if db != "" {
		u.Path = "/" + db
	}
	return u.String()
}

func newEstate(t testing.TB) *estate {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), testDSN(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	// Short: the path of a unix socket has a limit of about a hundred bytes.
	dir, err := os.MkdirTemp("", "tok")
	if err != nil {
		t.Fatal(err)
	}
	e := &estate{t: t, dir: dir, bin: built(t), base: filepath.Join(dir, "keys"), admin: pool, up: map[string]*exec.Cmd{}}
	t.Cleanup(func() {
		e.stop("tokenize", "vaultsvc", "hmacsvc")
		for i := range e.dbs {
			_, _ = pool.Exec(context.Background(), fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", e.name(i+1)))
		}
		pool.Close()
		_ = os.RemoveAll(dir)
	})
	e.db = e.database("")
	for _, suffix := range []string{"", "_v2"} {
		e.schema(suffix)
	}
	for _, d := range []string{"keys", "id/k_index", "id/dek"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	e.file("credential", "tokenize-service-store-credential-01")
	e.file("principals", `{"tokenize-service-store-credential-01": {"Name": "tokenize-svc", "Capabilities": ["vault:store"], "MaxRows": 100000},
		"gateway-to-vault-credential-000001": {"Name": "gateway", "Capabilities": ["vault:fetch"], "MaxRows": 100000, "CDEAttested": true}}`)
	e.shardinit()
	e.addresses()
	return e
}

func (e *estate) name(i int) string {
	return fmt.Sprintf("%s_%d", strings.ToLower(filepath.Base(e.dir)), i)
}

// database makes a new one, empty or a copy of another as it is on disk.
func (e *estate) database(of string) string {
	e.t.Helper()
	e.dbs++
	name := e.name(e.dbs)
	sql := "CREATE DATABASE " + name
	if of != "" {
		sql += " TEMPLATE " + of
	}
	if _, err := e.admin.Exec(e.t.Context(), sql); err != nil {
		e.t.Fatal(err)
	}
	return name
}

// use names the database for whoever starts next, or is told to look again.
func (e *estate) use(db string) {
	e.db = db
	e.file("dsn", testDSN(e.t, db))
}

func (e *estate) schema(suffix string) {
	e.t.Helper()
	e.use(e.db)
	e.sql(pg.Schema(pg.Config{Partitions: partitions, Suffix: suffix}))
	if suffix != "" {
		e.sql("DROP TABLE vault" + suffix + ", delta_watermark" + suffix) // no part of a rotation of k_index
	}
}

// sql runs statements, and is the one value they give.
func (e *estate) sql(statement string, args ...any) (value any) {
	e.t.Helper()
	pool, err := pgxpool.New(e.t.Context(), testDSN(e.t, e.db))
	if err != nil {
		e.t.Fatal(err)
	}
	defer pool.Close()
	if !strings.HasPrefix(statement, "SELECT") {
		if _, err := pool.Exec(e.t.Context(), statement, args...); err != nil {
			e.t.Fatalf("%.80s: %v", statement, err)
		}
		return nil
	}
	if err := pool.QueryRow(e.t.Context(), statement, args...).Scan(&value); err != nil {
		e.t.Fatalf("%s: %v", statement, err)
	}
	return value
}

func (e *estate) file(name, content string) string {
	e.t.Helper()
	path := filepath.Join(e.dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return path
}

func (e *estate) shardinit() {
	e.t.Helper()
	if err := os.RemoveAll(e.path("shards")); err != nil {
		e.t.Fatal(err)
	}
	if out, err := program(e.t.Context(), filepath.Join(e.bin, "shardinit"), "-dir", e.path("shards"), "-partitions", strconv.Itoa(partitions)).CombinedOutput(); err != nil {
		e.t.Fatalf("%v\n%s", err, out)
	}
}

func (e *estate) path(name string) string { return filepath.Join(e.dir, name) }

// run is one of the tools: what it printed, and an error with what it logged.
func (e *estate) run(name string, args ...string) (string, error) {
	cmd := program(e.t.Context(), filepath.Join(e.bin, name), args...)
	var out, log bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader("yes\n"), &out, &log
	if err := cmd.Run(); err != nil {
		e.mayLock(log.String())
		return out.String(), fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, lastLines(log.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// mayLock skips the test where a program that holds a key may not lock its memory: it
// refuses to run there, as it should.
func (e *estate) mayLock(said string) {
	if strings.Contains(said, "RLIMIT_MEMLOCK") && os.Getenv("TOKENIZATION_TEST_PROGRAMS") == "" {
		e.t.Skip("a program may not lock its memory here, and refuses to hold a key; `make test-kms` runs this where it may")
	}
}

func lastLines(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(lines[max(0, len(lines)-4):], "\n")
}

func (e *estate) must(out string, err error) string {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

var unprotected = "-dev-allow-unprotected-memory"

// keySet is tok-keys set with this vault's directory and database.
func (e *estate) keySet(command string, args ...string) (string, error) {
	return e.run("tok-keys", append([]string{"set", command, "-base", e.base, "-dsn-file", e.path("dsn"), unprotected}, e.gated(args)...)...)
}

// gated adds the flag that a database without a standby needs.
func (e *estate) gated(args []string) []string {
	if e.gate {
		return args
	}
	return append([]string{"-dev-allow-unreplicated"}, args...)
}

// change prepares, activates and tidies.
func (e *estate) change(command string, args ...string) error {
	dir, err := e.keySet(command, args...)
	if err == nil {
		_, err = e.keySet("activate", "-prepared", dir)
	}
	if err == nil {
		_, err = e.keySet("tidy")
	}
	return err
}

// site makes the identities for a KMS and its approver.
func (e *estate) site(name string, k *transit) *site {
	e.t.Helper()
	ca := e.file("ca-"+name, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k.Certificate().Raw})))
	return e.siteOf(name, "vault-transit", func(string) string {
		return "VAULT_ADDR=" + k.URL + "\nVAULT_CACERT=" + ca + "\nVAULT_TOKEN_FILE=" + e.file("token-"+name, "a-token-of-this-test") + "\n"
	}, func(key string) string { return "transit/" + key })
}

// siteOf is site for any KMS: env gives the settings of who, one of k_index, dek, custodian
// and approver.
func (e *estate) siteOf(name, kms string, env func(who string) string, key func(string) string) *site {
	e.t.Helper()
	id := func(dir, who string) string {
		dir = e.path(name + "-" + dir)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			e.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "kms.env"), []byte(env(who)), 0o600); err != nil {
			e.t.Fatal(err)
		}
		return dir
	}
	id("vault/k_index", "k_index")
	id("vault/dek", "dek")
	s := &site{custo: id("custodian", "custodian")}
	s.approver = []string{"-kms", kms, "-kms-key", key("custody-approver"), "-identity", id("approver", "approver"), "-approver-key", e.path(name + "-approver.key")}
	pin := e.must(e.run("tok-keys", append([]string{"set", "approver-new"}, s.approver...)...))
	s.target = []string{"-kms", kms, "-kms-key", "k_index=" + key("custody-index"), "-kms-key", "dek=" + key("custody-dek"),
		"-identity", e.path(name + "-vault"), "-custodian", s.custo, "-approver", pin}
	return s
}

// approve has a site's approver sign a request, and is the file with the approval.
func (e *estate) approve(by *site, request string) (string, error) {
	signed, err := e.run("tok-keys", append([]string{"set", "approve", "-request", e.file("request", request+"\n")}, by.approver...)...)
	return e.file("approval", signed+"\n"), err
}

// init makes the first set, from a key file.
func (e *estate) init(at *site, k1, dek1 string) {
	e.t.Helper()
	e.file("plain", "k_index:1:"+k1+"\ndek:1:"+dek1+"\n")
	if err := e.change("init", append([]string{"-vault-id", fmt.Sprint(e.sql("SELECT vault_id::text FROM custody_vault")),
		"-from-key-file", e.path("plain"), "-from", "k_index.1", "-from", "dek.1"}, at.target...)...); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.run("tok-keys", "match", "-key-set", e.set(), "-dsn-file", e.path("dsn"), unprotected, "-from-key-file", e.path("plain"), "-from", "k_index.1", "-from", "dek.1"); err != nil {
		e.t.Fatal(err)
	}
	if err := os.Remove(e.path("plain")); err != nil {
		e.t.Fatal(err)
	}
	e.must(e.keySet("forgotten"))
}

func (e *estate) set() string { return filepath.Join(e.base, "active", "current") }

// versions are those of a kind in the set in use.
func (e *estate) versions(kind string) (out []int) {
	entries, err := os.ReadDir(e.set())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, f := range entries {
		if v, ok := strings.CutPrefix(f.Name(), kind+"."); ok {
			n, _ := strconv.Atoi(v)
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func (e *estate) stop(names ...string) {
	for _, name := range names {
		if cmd := e.up[name]; cmd != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_ = cmd.Wait()
			delete(e.up, name)
		}
	}
}

func (e *estate) kill(name string) {
	if cmd := e.up[name]; cmd != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		delete(e.up, name)
	}
}

func (e *estate) log(name string) string {
	b, _ := os.ReadFile(e.path(name + ".log"))
	return string(b)
}

// start starts a service, and returns once it serves or has refused.
func (e *estate) start(name, until string, args ...string) error {
	e.t.Helper()
	log, err := os.Create(e.path(name + ".log"))
	if err != nil {
		e.t.Fatal(err)
	}
	defer log.Close()
	cmd := program(context.Background(), filepath.Join(e.bin, name), args...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	for range 1000 {
		if strings.Contains(e.log(name), until) {
			e.up[name] = &exec.Cmd{Process: cmd.Process}
			return nil
		}
		select {
		case <-done:
			said := e.log(name)
			e.mayLock(said)
			return fmt.Errorf("%s refused to start:\n%s", name, lastLines(said))
		case <-time.After(20 * time.Millisecond):
		}
	}
	_ = cmd.Process.Kill()
	return fmt.Errorf("%s neither serves nor ends:\n%s", name, lastLines(e.log(name)))
}

// addresses picks free ports below the ones an operating system hands out: those can be
// somebody's connection by the time a service listens.
func (e *estate) addresses() {
	taken := []net.Listener{}
	defer func() {
		for _, l := range taken {
			_ = l.Close()
		}
	}()
	for _, a := range []*string{&e.tok, &e.vault, &e.ready} {
		for {
			port, err := rand.Int(rand.Reader, big.NewInt(12000))
			if err != nil {
				e.t.Fatal(err)
			}
			*a = fmt.Sprintf("127.0.0.1:%d", 20000+port.Int64())
			if l, err := net.Listen("tcp", *a); err == nil {
				taken = append(taken, l)
				break
			}
		}
	}
}

// answers waits until a service that says it listens does.
func answers(address string, err error) error {
	for range 100 {
		if err != nil {
			return err
		}
		conn, derr := net.Dial("tcp", address)
		if derr == nil {
			return conn.Close()
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("nothing listens at %s", address)
}

func (e *estate) hmacsvc(args ...string) error {
	e.stop("hmacsvc")
	return e.start("hmacsvc", "hmac service listening", append([]string{"-socket", e.path("h.sock"), "-key-set", e.set(), unprotected}, args...)...)
}

func (e *estate) vaultsvc(args ...string) error {
	e.stop("vaultsvc")
	return answers(e.vault, e.start("vaultsvc", "vault service listening", append([]string{"-addr", e.vault, "-dsn-file", e.path("dsn"), "-principals", e.path("principals"),
		"-key-set", e.set(), "-dev-allow-plaintext", unprotected}, args...)...))
}

func (e *estate) tokenize(args ...string) error {
	e.stop("tokenize")
	return answers(e.tok, e.start("tokenize", "tokenize service listening", append([]string{"-addr", e.tok, "-admin-addr", e.ready, "-dsn-file", e.path("dsn"),
		"-hmac-socket", e.path("h.sock"), "-hmac-conns", "2", "-shard-dir", e.path("shards"), "-partitions", strconv.Itoa(partitions),
		"-vault-endpoint", "http://" + e.vault, "-vault-credential-file", e.path("credential"), "-allow-loopback-http",
		"-dev-allow-plaintext"}, e.gated(args)...)...))
}

func (e *estate) rotate(phase string, args ...string) (string, error) {
	return e.run("rotate", append([]string{phase, "-dsn-file", e.path("dsn"), "-partitions", strconv.Itoa(partitions), "-shard-dir", e.path("shards"),
		"-key-set", e.set(), unprotected, "-yes"}, e.gated(args)...)...)
}

func post(address, path, credential string, in, out any) (int, error) {
	body, _ := json.Marshal(in)
	req, err := http.NewRequest(http.MethodPost, "http://"+address+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+credential)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("%s: %d %s", path, resp.StatusCode, raw)
	}
	return resp.StatusCode, json.Unmarshal(raw, out)
}

// ask gives cards to the tokenize service and is their tokens.
func (e *estate) ask(cards ...string) ([]string, error) {
	var out struct{ Tokens []string }
	if _, err := post(e.tok, "/v1/tokenize", "", map[string]any{"pans": cards}, &out); err != nil {
		return nil, err
	}
	if len(out.Tokens) != len(cards) {
		return nil, fmt.Errorf("%d tokens for %d cards", len(out.Tokens), len(cards))
	}
	return out.Tokens, nil
}

// open gives tokens to the vault service and is their cards.
func (e *estate) open(tokens ...string) (map[string]string, error) {
	var out struct{ Entries []struct{ Token, PAN string } }
	if _, err := post(e.vault, "/v1/fetch", "gateway-to-vault-credential-000001", map[string]any{"tokens": tokens}, &out); err != nil {
		return nil, err
	}
	cards := map[string]string{}
	for _, x := range out.Entries {
		cards[x.Token] = x.PAN
	}
	return cards, nil
}

// card is a number with a valid check digit.
func card(i int) string {
	body, sum := fmt.Sprintf("4%014d", i), 0
	for i := range body {
		d := int(body[len(body)-1-i] - '0')
		if i%2 == 0 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return body + strconv.Itoa((10-sum%10)%10)
}

var hexKey = regexp.MustCompile(`^[0-9a-f]{64}$`)

func newKey() string {
	b := make([]byte, 32)
	for !hexKey.MatchString(fmt.Sprintf("%x", b)) || binary.BigEndian.Uint64(b) == 0 {
		_, _ = rand.Read(b)
	}
	return fmt.Sprintf("%x", b)
}
