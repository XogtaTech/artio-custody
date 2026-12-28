package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/envelope"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/vaultsvc"
	"github.com/xogtatech/artio-custody/vaultsvc/vaultstore"
)

// A database of each earlier release that made another schema, with cards in it, gets what an install gives it, and the
// program starts on it: a card is revealed, a reveal is charged and given back, and an export goes out with two approvals.
func TestTheProgramOnADatabaseOfEachEarlierRelease(t *testing.T) {
	dsn := os.Getenv("TOKENIZATION_TEST_DSN")
	if dsn == "" {
		t.Skip("TOKENIZATION_TEST_DSN not set")
	}
	mayLock(t, os.Getenv("CUSTODY_SCHEMAGEN") != "")
	files, err := os.ReadDir("testdata/schemas")
	if err != nil || len(files) < 5 {
		t.Fatal(files, err)
	}
	dir := t.TempDir()
	program := filepath.Join(dir, "vaultsvc")
	if out, err := exec.Command("go", "build", "-o", program, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	later := pg.LaterTables
	if schemagen := os.Getenv("CUSTODY_SCHEMAGEN"); schemagen != "" { // ci/standalone.sh: as it is built by itself
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test only: the program that ci/standalone.sh names
		out, err := exec.Command(schemagen, "-key-custody").Output() // #nosec G204 -- the program under test
		if err != nil {
			t.Fatal(err)
		}
		later = string(out)
	}
	for _, f := range files {
		t.Run(strings.ReplaceAll(strings.TrimSuffix(f.Name(), ".sql"), ".", "_"), func(t *testing.T) {
			schema, err := os.ReadFile("testdata/schemas/" + f.Name())
			if err != nil {
				t.Fatal(err)
			}
			onDatabaseOf(t, dsn, program, string(schema), later)
		})
	}
}

func onDatabaseOf(t *testing.T, dsn, program, schema, later string) {
	ctx, done := context.WithTimeout(context.Background(), time.Minute)
	defer done()
	// As the first schema in each session's path, so that the program finds it there.
	in := func(schema string) (string, *pgxpool.Pool) {
		t.Helper()
		at, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		q := at.Query()
		q.Set("search_path", schema)
		at.RawQuery = q.Encode()
		p, err := pgxpool.New(ctx, at.String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE; CREATE SCHEMA "+schema); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = p.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
			p.Close()
		})
		return at.String(), p
	}
	do := func(p *pgxpool.Pool, q string) {
		t.Helper()
		if _, err := p.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	olderDSN, older := in("custody_upgrade")
	do(older, schema)

	// The cards, written by the store of now and taken over as rows, which have been the same since the first release.
	material := bytes.Repeat([]byte{7, 9}, keys.Size/2)
	ring, err := keys.NewRing(keys.PurposeDEK, false)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := ring.Load(keys.PurposeDEK, 1, bytes.Clone(material))
	if err != nil {
		t.Fatal(err)
	}
	set, err := vaultsvc.NewKeyset(dek)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = set.Destroy() }()
	_, beside := in("custody_upgrade_cards")
	do(beside, pg.Schema(pg.Config{Partitions: 2}))
	store, err := vaultstore.New(beside, "vault")
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	v, err := vaultsvc.New(store, set, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	const card = "4000000000000002"
	tokens := make([]token.Token, 3)
	if err := token.GenerateBatch(tokens); err != nil {
		t.Fatal(err)
	}
	var cards []vaultsvc.StoreRequest
	for _, tok := range tokens {
		cards = append(cards, vaultsvc.StoreRequest{Token: tok, PAN: []byte(card)})
	}
	if err := v.Store(ctx, "tokenize-svc", cards); err != nil {
		t.Fatal(err)
	}
	do(older, `INSERT INTO vault (token, pan_ct, dek_version, created_at) SELECT token, pan_ct, dek_version, created_at FROM custody_upgrade_cards.vault`)

	// What roles/custody/setup.sh of the installer runs in each install.
	do(older, later)

	dir := t.TempDir()
	file := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	principals, err := json.Marshal(map[string]vaultsvc.Principal{
		"gateway":  {Name: "gateway", Capabilities: []vaultsvc.Capability{vaultsvc.CapFetch, vaultsvc.CapRevealState}, CDEAttested: true, MaxRows: 100},
		"exporter": {Name: "exporter", Capabilities: []vaultsvc.Capability{vaultsvc.CapFetchBulk}, CDEAttested: true, MaxRows: 20_000},
		"alice":    {Name: "alice", Capabilities: []vaultsvc.Capability{vaultsvc.CapExportApprove}},
		"bob":      {Name: "bob", Capabilities: []vaultsvc.Capability{vaultsvc.CapExportApprove}},
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	var said bytes.Buffer
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test only: the program that this test has built
	run := exec.CommandContext(ctx, program, "-addr", addr, "-dsn-file", file("dsn", olderDSN), "-key-file", file("keys", "dek:1:"+hex.EncodeToString(material)+"\n"), // #nosec G204 -- the program under test
		"-principals", file("principals", string(principals)), "-dev-allow-plaintext", "-dev-allow-unprotected-memory")
	run.Stdout, run.Stderr = &said, &said
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- run.Wait() }()
	defer func() { _ = run.Process.Kill(); <-ended }()
	ask := func(path, who string, body map[string]any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+who)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			return 0, map[string]any{"error": err.Error()}
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		out := map[string]any{}
		if json.Unmarshal(b, &out) != nil {
			out["bytes"] = len(b)
		}
		return resp.StatusCode, out
	}
	fetch := map[string]any{"tokens": []string{tokens[0].String()}}
	code, out := 0, map[string]any(nil)
	for code == 0 {
		select {
		case err := <-ended:
			ended <- err
			t.Fatalf("it does not start: %v\n%s", err, said.String())
		case <-time.After(50 * time.Millisecond):
		}
		code, out = ask("/v1/fetch", "gateway", fetch)
	}
	if code != http.StatusOK || !strings.Contains(fmt.Sprint(out), card) {
		t.Errorf("revealing a card: %d %v", code, out)
	}
	now, window := time.Now().UTC().Format(time.RFC3339Nano), time.Hour.Microseconds()
	code, out = ask("/v1/reveal/state/charge", "gateway", map[string]any{"grant": "g", "rows": 2, "max": 100, "window_us": window, "now": now, "clear_max": 100, "max_failed": 100})
	if code != http.StatusOK || out["refused"] != "" {
		t.Fatalf("a reveal's charge: %d %v", code, out)
	}
	if code, out = ask("/v1/reveal/state/refund", "gateway", map[string]any{"grant": "g", "window_us": window, "slot": out["slot"], "slot_len": out["slot_len"], "rows": 1, "failed": 1, "now": now}); code != http.StatusOK || out["refunded"] != true {
		t.Errorf("giving it back: %d %v", code, out)
	}
	priv, err := envelope.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	many := make([]string, vaultsvc.DefaultExportPolicy.DualApprovalAbove+1)
	for i := range many {
		many[i] = tokens[i%len(tokens)].String()
	}
	export := map[string]any{"tokens": many, "recipient_key": hex.EncodeToString(priv.PublicKey().Bytes()), "recipient_name": "processor"}
	if code, _ := ask("/v1/export", "exporter", export); code != http.StatusForbidden {
		t.Errorf("a large export without approvals: %d", code)
	}
	var ids []any
	for _, who := range []string{"alice", "bob"} {
		code, out := ask("/v1/export/approvals", who, map[string]any{"requester": "exporter", "recipient_key": export["recipient_key"], "tokens_sha256": vaultsvc.ExportDigest(many), "rows": len(many), "ttl_seconds": 600})
		if out["approval_id"] == nil {
			t.Fatalf("%s's approval: %d %v", who, code, out)
		}
		ids = append(ids, out["approval_id"])
	}
	export["approval_ids"] = ids
	if code, out := ask("/v1/export", "exporter", export); code != http.StatusOK {
		t.Errorf("with two approvals: %d %v", code, out)
	}
}

// mayLock is whether the program may lock its memory here, as it does with keys in it: on Linux a user's limit is low. It is
// skipped then, and not where ci/standalone.sh has called it, which raises the limit first.
func mayLock(t *testing.T, called bool) {
	t.Helper()
	const memlock = 8 // RLIMIT_MEMLOCK
	var l syscall.Rlimit
	if runtime.GOOS != "linux" || os.Geteuid() == 0 || syscall.Getrlimit(memlock, &l) != nil || l.Cur > 1<<40 {
		return
	}
	why := fmt.Sprintf("the program locks its memory, and here only %d kB may be locked: sudo prlimit --pid $$ --memlock=unlimited:unlimited", l.Cur/1024)
	if called {
		t.Fatal(why)
	}
	t.Skip(why + ". ci/standalone.sh does so, and runs this")
}
