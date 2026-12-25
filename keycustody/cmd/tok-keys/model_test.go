package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The model: a vault through moves between KMSs, rotations of both keys, services started
// again, wrong pins, older copies put back, and commands that are killed, in random orders
// with fixed seeds. After every step the services have to serve, or refuse for a reason
// that the step gave them, and then:
//
//   - every card has the one token it was first given, asked again;
//   - every token opens to its card;
//   - no two keys had one number.
//
// The oracle is what callers were given. TOKENIZATION_MODEL_SEEDS=<from>-<to> runs others.
type model struct {
	*estate
	r       *sequence
	sites   []*site
	kms     []*transit
	at      int // the site in use
	kept    int // the previous one, or -1
	custody []string

	mu    sync.Mutex
	cards map[string]string // what was given to callers
	next  int

	next2   int    // which index is the next one
	phase   string // of a k_index rotation: "", dual, built, swapped
	target  int    // and its version
	mark    string
	pinned  []string // vaultsvc's flags
	numbers map[string]string
	copies  []*copied
	done    []string
	over    bool // nothing more can be asked of this vault
}

// sequence gives the same numbers for the same seed.
type sequence struct{ seed, n uint64 }

func (s *sequence) IntN(n int) int {
	s.n++
	sum := sha256.Sum256(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, s.seed), s.n))
	return int(binary.BigEndian.Uint32(sum[:]) % uint32(n)) // #nosec G115 -- a small n, by the calls here
}

// copied is a copy of the database or the key directory, and what the model knew then.
type copied struct {
	db, base string
	was      model
	cards    map[string]string
}

func (m *model) fail(format string, args ...any) {
	m.t.Helper()
	m.t.Fatalf("%s\nafter: %s", fmt.Sprintf(format, args...), strings.Join(m.done, ", "))
}

func (m *model) ok(err error) {
	m.t.Helper()
	if err != nil {
		m.fail("%v", err)
	}
}

func newModel(t *testing.T, seed uint64) *model {
	m := &model{estate: newEstate(t), r: &sequence{seed: seed}, kept: -1, cards: map[string]string{}, numbers: map[string]string{}}
	for _, name := range []string{"a", "b"} {
		k := newTransit()
		t.Cleanup(k.Close)
		m.kms = append(m.kms, k)
		m.sites = append(m.sites, m.site(name, k))
	}
	m.init(m.sites[0], newKey(), newKey())
	m.ok(m.serve())
	m.issue(5)
	return m
}

func (m *model) highest(kind string) int { v := m.versions(kind); return v[len(v)-1] }

// nextIndex is the table of the rotation there is, or of the next one.
func (m *model) nextIndex() string { return fmt.Sprintf("pan_index_v%d", 2+m.next2) }

// rotate is estate.rotate with that table.
func (m *model) rotate(phase string, args ...string) (string, error) {
	return m.estate.rotate(phase, append([]string{"-v2-table", m.nextIndex()}, args...)...)
}

// tokenizeFlags are the ones a rotation gives.
func (m *model) tokenizeFlags() []string {
	if m.phase == "dual" || m.phase == "built" {
		return []string{"-dual-write-table", m.nextIndex(), "-dual-write-key-version", strconv.Itoa(m.target)}
	}
	return nil
}

func (m *model) serve() error {
	if m.up["hmacsvc"] == nil {
		if err := m.hmacsvc(); err != nil {
			return err
		}
	}
	if m.up["vaultsvc"] == nil {
		if err := m.vaultsvc(m.pinned...); err != nil {
			return err
		}
	}
	if m.up["tokenize"] == nil {
		return m.tokenize(m.tokenizeFlags()...)
	}
	return nil
}

func (m *model) restart(names ...string) {
	m.t.Helper()
	m.stop(names...)
	m.ok(m.serve())
}

// issue gives n new cards tokens; a refusal is the caller's to judge.
func (m *model) issue(n int) {
	m.t.Helper()
	m.ok(m.issued(n))
}

func (m *model) issued(n int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cards := make([]string, n)
	for i := range cards {
		m.next++
		cards[i] = card(m.next)
	}
	toks, err := m.ask(cards...)
	if err != nil {
		return err
	}
	for i, c := range cards {
		m.cards[c] = toks[i]
	}
	return nil
}

// check is the property.
func (m *model) check() {
	m.t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	cards := slices.Sorted(maps.Keys(m.cards))
	toks, err := m.ask(cards...)
	m.ok(err)
	for i, c := range cards {
		if toks[i] != m.cards[c] {
			m.fail("card %d had the token %s, and now it has %s", i, m.cards[c], toks[i])
		}
	}
	opened, err := m.open(toks...)
	m.ok(err)
	for i, c := range cards {
		if opened[toks[i]] != c {
			m.fail("token %s does not open to its card", toks[i])
		}
	}
	// Every version, for ever.
	for _, kind := range []string{"k_index", "dek"} {
		for _, v := range m.versions(kind) {
			name := fmt.Sprintf("%s.%d", kind, v)
			is, _ := m.sql("SELECT string_agg(encode(check_value, 'hex'), '') FROM key_version WHERE kind = $1 AND version = $2", kind, v).(string)
			if was := m.numbers[name]; was != "" && is != "" && was != is {
				m.fail("%s was one key and is another", name)
			}
			if is != "" { // an older database does not know the newest
				m.numbers[name] = is
			}
		}
	}
}

func (m *model) custodians() []string {
	args := []string{"-custodian", m.sites[m.at].custo}
	if m.kept >= 0 {
		args = append(args, "-previous-custodian", m.sites[m.kept].custo)
	}
	return args
}

// writing runs f while cards go on being given tokens. What is refused meanwhile was not
// given.
func (m *model) writing(f func()) {
	ctx, stop := context.WithCancel(context.Background())
	var ended sync.WaitGroup
	ended.Go(func() {
		for ctx.Err() == nil {
			_ = m.issued(3)
			time.Sleep(5 * time.Millisecond)
		}
	})
	f()
	stop()
	ended.Wait()
}

type step struct {
	name string
	can  func(m *model) bool
	do   func(m *model)
}

func (m *model) hasRetiredShards() bool {
	old, _ := filepath.Glob(m.path("shards/*.v1")) // none after shards were made anew
	return len(old) == partitions
}

// further are the steps that take a rotation further.
var further = map[string]bool{"new k_index": true, "begin rotation": true, "build": true, "swap": true, "rollback": true, "drop": true, "remove k_index": true, "retire": true, "new dek": true, "rotate dek": true, "rotate and remove dek": true, "remove dek": true}

func always(*model) bool { return true }

// newer is whether the set has a DEK that no card was sealed under yet.
func (m *model) newer() bool {
	return m.sql("SELECT bool_or(NOT used) FROM key_version WHERE kind = 'dek' AND version = $1", m.highest("dek")) == true
}

var steps = []step{
	{"cards", always, func(m *model) { m.issue(1 + m.r.IntN(4)) }},
	{"restart hmacsvc", always, func(m *model) { m.restart("hmacsvc") }},
	{"restart vaultsvc", always, func(m *model) { m.restart("vaultsvc") }},
	{"restart tokenize", always, func(m *model) { m.restart("tokenize") }},
	{"restart all", always, func(m *model) { m.restart("tokenize", "vaultsvc", "hmacsvc") }},
	{"kill tokenize", always, func(m *model) { m.kill("tokenize"); m.ok(m.serve()) }},

	// Another k_index than the live one, by a wrong pin, under a tokenize that runs and one
	// that starts.
	{"wrong pin", func(m *model) bool { return len(m.versions("k_index")) > 1 }, func(m *model) {
		live := int(m.sql("SELECT version::int8 FROM key_version k JOIN index_key_check c ON c.check_hmac = k.check_value WHERE c.generation = 'pan_index'::regclass::oid").(int64))
		for _, v := range m.versions("k_index") {
			if v == live {
				continue
			}
			m.ok(m.hmacsvc("-key-version", strconv.Itoa(v)))
			if err := m.issued(1); err == nil {
				m.fail("answered with k_index v%d, and the index is v%d's", v, live)
			}
			if err := m.tokenize(m.tokenizeFlags()...); err == nil {
				m.fail("started on k_index v%d, and the index is v%d's", v, live)
			}
		}
		m.restart("hmacsvc")
	}},

	{"move", func(m *model) bool { return m.kept < 0 }, func(m *model) {
		to := 1 - m.at
		approval, err := m.approve(m.sites[m.at], m.must(m.keySet("request-switch", m.sites[to].target...)))
		m.ok(err)
		m.ok(m.change("switch", append([]string{"-approval", approval}, m.sites[to].target...)...))
		m.at, m.kept = to, m.at
	}},
	{"back", func(m *model) bool { return m.kept >= 0 }, func(m *model) {
		// The KMS that is left is gone, as far as this can tell.
		m.kms[m.at].set(true, 0)
		defer m.kms[m.at].set(false, 0)
		m.ok(m.change("back"))
		m.at, m.kept = m.kept, -1
	}},
	{"retire", func(m *model) bool { return m.kept >= 0 }, func(m *model) {
		approval, err := m.approve(m.sites[m.kept], m.must(m.keySet("request-retire")))
		m.ok(err)
		m.ok(m.change("retire", "-approval", approval))
		m.kept = -1
	}},
	{"rewrap", always, func(m *model) { m.ok(m.change("rewrap", m.custodians()...)) }},

	{"new dek", func(m *model) bool { return !m.newer() }, func(m *model) {
		m.ok(m.change("add", append([]string{"-kind", "dek"}, m.custodians()...)...))
		// A service that is started again then neither fails nor begins with the new one.
		m.restart("vaultsvc")
		m.issue(1)
		if !m.newer() {
			m.fail("a card is sealed under a DEK that nobody has begun to use")
		}
	}},
	// The new DEK begins: the rows move to it, while a vault service that was not told goes
	// on sealing under the old one. Then the old one is removed, or must not be.
	{"rotate dek", func(m *model) bool { return m.newer() }, func(m *model) {
		n := strconv.Itoa(m.highest("dek"))
		if m.r.IntN(2) == 0 {
			// From before the new key was made. It cannot open what moves, and says so, until
			// it is started again; what it seals meanwhile is under the old one.
			defer m.restart("vaultsvc")
		} else {
			m.restart("vaultsvc") // which has both, and goes on under the old one
		}
		m.writing(func() {
			_, err := m.run("vaultsvc", "-dsn-file", m.path("dsn"), "-key-set", m.set(), "-current-dek", n, "-rotate-dek", "-rotate-operator", "model", "-dev-allow-unreplicated", unprotected)
			if err != nil && !strings.Contains(err.Error(), "rows are still under the version being retired") {
				m.fail("%v", err)
			}
		})
	}},
	{"remove dek", func(m *model) bool { return len(m.versions("dek")) > 1 }, func(m *model) {
		v := m.versions("dek")
		n := v[m.r.IntN(len(v))]
		m.writing(func() {
			if err := m.change("remove", "-key", fmt.Sprintf("dek.%d", n)); err != nil && !refused(err) {
				m.fail("%v", err)
			}
		})
		m.settle()
	}},

	// The same with no card coming while the rows move, so that nothing is left under the old
	// one, and a vault service that was told nothing and still seals under it while it goes.
	{"rotate and remove dek", func(m *model) bool { return m.newer() }, func(m *model) {
		old := m.versions("dek")
		m.restart("vaultsvc")
		m.must(m.run("vaultsvc", "-dsn-file", m.path("dsn"), "-key-set", m.set(), "-current-dek", strconv.Itoa(m.highest("dek")), "-rotate-dek", "-rotate-operator", "model", "-dev-allow-unreplicated", unprotected))
		remove := func() {
			for _, v := range old[:len(old)-1] {
				if err := m.change("remove", "-key", fmt.Sprintf("dek.%d", v)); err != nil && !refused(err) {
					m.fail("%v", err)
				}
			}
		}
		if m.r.IntN(2) == 0 {
			m.writing(remove)
		} else {
			remove() // and its next card comes when the key is gone
			_ = m.issued(2)
		}
		m.settle()
	}},

	{"new k_index", func(m *model) bool { return m.phase == "" && len(m.versions("k_index")) == 1 }, func(m *model) {
		m.ok(m.change("add", append([]string{"-kind", "k_index"}, m.custodians()...)...))
	}},
	{"begin rotation", func(m *model) bool {
		return m.phase == "" && m.highest("k_index") > int(m.sql("SELECT coalesce(max(version) FILTER (WHERE used), 0)::int8 FROM key_version WHERE kind = 'k_index'").(int64))
	}, func(m *model) {
		if m.sql("SELECT to_regclass($1) IS NULL", m.nextIndex()) == true {
			m.next2++ // its partitions keep their names when it goes live, so each has new ones
			m.schema(m.nextIndex()[len("pan_index"):])
		}
		m.mark = lastLines(m.must(m.rotate("watermark")))
		m.phase, m.target = "dual", m.highest("k_index")
		m.restart("hmacsvc", "tokenize")
	}},
	{"build", func(m *model) bool { return m.phase == "dual" || m.phase == "built" }, func(m *model) {
		m.writing(func() { m.must(m.rotate("build", "-k2-version", strconv.Itoa(m.target), "-watermark", m.mark)) })
		m.phase = "built"
	}},
	{"build on an old one", func(m *model) bool { return m.phase == "built" }, func(m *model) {
		live := int(m.sql("SELECT version::int8 FROM key_version k JOIN index_key_check c ON c.check_hmac = k.check_value WHERE c.generation = 'pan_index'::regclass::oid").(int64))
		if _, err := m.rotate("build", "-k2-version", strconv.Itoa(live), "-watermark", m.mark); err == nil {
			m.fail("built the next index with the live one's key")
		}
	}},
	{"swap", func(m *model) bool { return m.phase == "built" }, func(m *model) {
		m.stop("tokenize")
		// A dual write that was cut short is in the first index alone: a new pass takes it.
		m.mark = lastLines(m.must(m.rotate("watermark")))
		m.must(m.rotate("build", "-k2-version", strconv.Itoa(m.target), "-watermark", m.mark))
		m.must(m.rotate("swap", "-k2-version", strconv.Itoa(m.target), "-sample", "50"))
		m.phase = "swapped"
		m.ok(m.serve())
	}},
	{"rollback", func(m *model) bool { return m.phase == "swapped" && m.hasRetiredShards() }, func(m *model) {
		m.stop("tokenize")
		v := m.versions("k_index")
		m.must(m.rotate("rollback", "-k2-version", strconv.Itoa(m.target), "-k1-version", strconv.Itoa(v[len(v)-2])))
		m.mark = lastLines(m.must(m.rotate("watermark")))
		m.phase = "dual"
		m.ok(m.serve())
	}},
	{"abandon", func(m *model) bool { return m.phase == "dual" || m.phase == "built" }, func(m *model) {
		m.stop("tokenize")
		m.must(m.rotate("abandon"))
		m.phase = ""
		m.ok(m.serve())
		m.check()
		m.ok(m.change("remove", "-key", fmt.Sprintf("k_index.%d", m.target)))
	}},
	{"drop", func(m *model) bool { return m.phase == "swapped" }, func(m *model) {
		m.must(m.rotate("drop-v1", "-k2-version", strconv.Itoa(m.target)))
		m.phase = ""
	}},
	{"remove k_index", func(m *model) bool { return len(m.versions("k_index")) > 1 }, func(m *model) {
		v := m.versions("k_index")
		n := v[m.r.IntN(len(v))]
		err := m.change("remove", "-key", fmt.Sprintf("k_index.%d", n))
		if err != nil && !refused(err) {
			m.fail("%v", err)
		}
		if err == nil && m.phase == "swapped" {
			m.fail("removed k_index.%d, and a rollback needs the last two", n)
		}
	}},

	// A dump and restore: other oids, so the checks are of tables that are not there.
	{"dump and restore", always, func(m *model) {
		m.stop("tokenize", "vaultsvc")
		m.sql("UPDATE index_key_check SET generation = (generation::int8 + 1000000)::oid")
		m.restartOnUnproved()
	}},

	{"copy", func(m *model) bool { return len(m.copies) < 3 }, func(m *model) {
		m.stop("tokenize", "vaultsvc")
		c := &copied{db: m.database(m.db), base: m.path(fmt.Sprintf("keys-%d", len(m.done))), was: model{at: m.at, kept: m.kept, phase: m.phase, target: m.target, mark: m.mark, next2: m.next2}, cards: maps.Clone(m.cards)}
		m.ok(os.CopyFS(c.base, os.DirFS(m.base)))
		m.copies = append(m.copies, c)
		m.ok(m.serve())
	}},
	// An older copy of the keys with the database there is. If it lacks a key that is
	// needed the services refuse; a new one gets a number that none had.
	{"older keys", func(m *model) bool { return len(m.copies) > 0 }, func(m *model) {
		c := m.copies[m.r.IntN(len(m.copies))]
		now := m.path("keys-now")
		m.ok(os.Rename(m.base, now))
		m.ok(os.CopyFS(m.base, os.DirFS(c.base)))
		at, kept := m.at, m.kept
		m.at, m.kept = c.was.at, c.was.kept
		m.stop("tokenize", "vaultsvc", "hmacsvc")
		if err := m.serve(); err == nil {
			_ = m.issued(2)
			m.check()
		}
		reused := map[string]int{}
		for _, kind := range []string{"dek", "k_index"} {
			before := int(m.sql("SELECT max(version)::int8 FROM key_version WHERE kind = $1", kind).(int64))
			if err := m.change("add", append([]string{"-kind", kind}, m.custodians()...)...); err == nil {
				n := m.highest(kind)
				if n <= before {
					m.fail("a new %s got the number %d, and there were %d", kind, n, before)
				}
				if _, err := os.Stat(filepath.Join(now, "active", "current", fmt.Sprintf("%s.%d", kind, n))); err == nil {
					reused[kind] = n
				}
			}
		}
		m.stop("tokenize", "vaultsvc", "hmacsvc")
		m.ok(os.RemoveAll(m.base))
		m.ok(os.Rename(now, m.base))
		m.at, m.kept = at, kept
		if len(reused) > 0 {
			// This database is an older one too, and did not know a number that the newer
			// keys have. Nothing can know that then. It has two keys now, and that is said by
			// whatever comes to it first.
			m.over = true
			if reused["dek"] != 0 {
				if err := m.serve(); err == nil || !strings.Contains(err.Error(), "recorded with another key") {
					m.fail("dek.%d has two keys, and: %v", reused["dek"], err)
				}
			}
			if n := reused["k_index"]; n != 0 {
				if _, err := m.rotate("build", "-k2-version", strconv.Itoa(n)); err == nil || !strings.Contains(err.Error(), "recorded with another key") {
					m.fail("k_index.%d has two keys, and: %v", n, err)
				}
			}
			return
		}
		m.settle()
	}},
	// An older copy of the database with the keys there are; the cards since are gone, and
	// so are the shards, or not: those then know tokens that the database does not.
	{"older database", func(m *model) bool { return len(m.copies) > 0 }, func(m *model) { m.older(false) }},
	{"failover that loses rows", func(m *model) bool { return len(m.copies) > 0 }, func(m *model) { m.older(true) }},

	{"a KMS dies in a change", always, func(m *model) {
		k := m.kms[m.at]
		k.set(false, 1+m.r.IntN(12))
		_ = m.change("rewrap", m.custodians()...)
		k.set(false, 0)
		m.stop("vaultsvc", "hmacsvc")
		m.ok(m.serve())
		m.ok(func() error { _, err := m.keySet("tidy"); return err }())
	}},
	{"a change is killed", always, func(m *model) {
		dir, err := m.keySet("rewrap", m.custodians()...)
		m.ok(err)
		ctx, cancel := context.WithTimeout(m.t.Context(), time.Duration(m.r.IntN(60))*time.Millisecond)
		_ = program(ctx, filepath.Join(m.bin, "tok-keys"), "set", "activate", "-base", m.base, "-prepared", dir, "-dsn-file", m.path("dsn"), unprotected).Run()
		cancel()
		m.stop("vaultsvc", "hmacsvc")
		m.ok(m.serve())
	}},
}

// refused is a removal that the vault still needs the key for, or that is of the last or
// the newest one.
func refused(err error) bool {
	for _, why := range []string{"still need", "is not an older version", "new cards are sealed under this one", "again", "nothing says which k_index"} {
		if strings.Contains(err.Error(), why) {
			return true
		}
	}
	return false
}

// settle has a service that no longer may write, or does not hold a key, started again.
func (m *model) settle() {
	m.t.Helper()
	if m.up["vaultsvc"] == nil || m.up["hmacsvc"] == nil || m.up["tokenize"] == nil || m.issued(1) != nil {
		m.stop("tokenize", "vaultsvc", "hmacsvc")
		m.ok(m.serve())
	}
}

// restartOnUnproved starts the services on an index that nothing says the key of.
func (m *model) restartOnUnproved() {
	m.t.Helper()
	live := m.cardsKey()
	for _, v := range m.versions("k_index") {
		m.ok(m.hmacsvc("-key-version", strconv.Itoa(v)))
		if m.up["vaultsvc"] == nil {
			m.ok(m.vaultsvc(m.pinned...))
		}
		if err := m.tokenize(m.tokenizeFlags()...); err == nil {
			m.fail("started on an index with cards and no check, on k_index v%d", v)
		}
		if _, err := m.rotate("prove", "-hmac-socket", m.path("h.sock")); (err == nil) != (v == live) {
			m.fail("proved k_index v%d, and the index is v%d's: %v", v, live, err)
		}
	}
	if m.phase == "dual" || m.phase == "built" {
		m.ok(m.hmacsvc())
		m.must(m.rotate("prove", "-hmac-socket", m.path("h.sock"), "-k2-version", strconv.Itoa(m.target)))
	}
	if m.phase == "swapped" {
		m.stop("tokenize") // the retired index has no check either, until its key is no longer kept
	}
	m.restart("hmacsvc", "tokenize")
}

// cardsKey is the version the live index is built with, by the model's own account.
func (m *model) cardsKey() int {
	v := m.versions("k_index")
	if m.phase == "swapped" || len(v) == 1 {
		return v[len(v)-1]
	}
	if m.phase == "" && m.sql("SELECT coalesce(bool_or(used), false) FROM key_version WHERE kind = 'k_index' AND version = $1", v[len(v)-1]) == true && m.sql("SELECT to_regclass($1) IS NULL", m.nextIndex()) == true {
		return v[len(v)-1]
	}
	return v[len(v)-2]
}

func (m *model) older(shards bool) {
	c := m.copies[m.r.IntN(len(m.copies))]
	// Without the services' leave: they go on, and are told of the other database.
	db := m.database(c.db)
	lacks := []string{}
	newer := m.db
	m.use(db)
	for kind, needs := range map[string]string{
		"dek":     "SELECT EXISTS (SELECT 1 FROM key_version WHERE kind = 'dek' AND version = $1 AND used AND NOT retired)",
		"k_index": "SELECT EXISTS (SELECT 1 FROM key_version k JOIN index_key_check c ON c.check_hmac = k.check_value WHERE k.version = $1 AND c.generation = 'pan_index'::regclass::oid)",
	} {
		have := m.versions(kind)
		for v := 1; v <= 60; v++ {
			if !slices.Contains(have, v) && m.sql(needs, v) == true {
				lacks = append(lacks, fmt.Sprintf("%s.%d", kind, v))
			}
		}
	}
	cards := m.cards
	phase, target, mark, next2 := m.phase, m.target, m.mark, m.next2
	m.cards, m.phase, m.target, m.mark, m.next2 = maps.Clone(c.cards), c.was.phase, c.was.target, c.was.mark, c.was.next2
	m.stop("tokenize")
	if shards {
		if m.up["vaultsvc"] != nil {
			_ = m.up["vaultsvc"].Process.Signal(syscall.SIGHUP)
			time.Sleep(200 * time.Millisecond)
		}
	} else {
		m.stop("vaultsvc", "hmacsvc")
		m.shardinit() // and here they are of the rows that are gone as well
	}
	err := m.serve()
	if shards && err != nil && strings.Contains(err.Error(), "not of this database's history") {
		m.shardinit() // as it says
		err = m.serve()
	}
	if err == nil && len(lacks) == 0 {
		// From here on this is the vault. A card that was lost comes again: whatever token it
		// has now, the vault knows it.
		for card := range cards {
			if m.cards[card] != "" {
				continue
			}
			toks, err := m.ask(card)
			if err != nil {
				m.fail("a card whose rows are gone: %v", err)
			}
			if opened, err := m.open(toks...); err != nil || opened[toks[0]] != card {
				m.fail("a card whose rows are gone was given the token %s, which the vault does not open: %v", toks[0], err)
			}
			m.cards[card] = toks[0]
		}
		return
	}
	// A key that is needed is gone from the keys. It is refused, and the operator goes back
	// to the newer database.
	if err == nil && !shards {
		m.fail("the services started without %v, which the older database needs", lacks)
	}
	if err != nil && len(lacks) == 0 {
		m.fail("%v", err)
	}
	m.stop("tokenize", "vaultsvc", "hmacsvc")
	m.use(newer)
	m.cards, m.phase, m.target, m.mark, m.next2 = cards, phase, target, mark, next2
	m.shardinit()
	m.ok(m.serve())
}

func TestModel(t *testing.T) {
	from, to, length := uint64(1), uint64(6), 30
	if s := os.Getenv("TOKENIZATION_MODEL_SEEDS"); s != "" {
		if _, err := fmt.Sscanf(s, "%d-%d", &from, &to); err != nil {
			t.Fatal(err)
		}
	}
	var counted sync.Mutex
	ran := map[string]int{}
	t.Cleanup(func() { t.Log(ran) })
	for seed := from; seed <= to; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			m := newModel(t, seed)
			for range length {
				var can []step
				for _, s := range steps {
					if s.can(m) {
						can = append(can, s)
						if further[s.name] { // or a rotation is seldom seen to its end
							can = append(can, s, s, s)
						}
					}
				}
				s := can[m.r.IntN(len(can))]
				m.done = append(m.done, s.name)
				s.do(m)
				counted.Lock()
				ran[s.name]++
				counted.Unlock()
				if m.over {
					return
				}
				m.check()
			}
			m.stop("tokenize", "vaultsvc", "hmacsvc")
			m.ok(m.serve())
			m.check()
		})
	}
}
