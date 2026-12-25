package main

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// With the real standby gate, which the other tests here do without: while the synchronous
// standby does not answer, nothing is swapped, dropped, moved to another DEK or removed, and
// no key is marked. It is what `make dr-up` starts, and is paused.
func TestNothingGoesWithoutTheStandby(t *testing.T) {
	standby := os.Getenv("TOKENIZATION_DR_STANDBY_CONTAINER")
	if standby == "" {
		t.Skip("TOKENIZATION_DR_STANDBY_CONTAINER is not set; run `make dr-up test-kms`")
	}
	docker := func(what string) {
		t.Helper()
		if out, err := program(context.Background(), "docker", what, standby).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v\n%s", what, standby, err, out)
		}
	}
	e := newEstate(t)
	e.gate = true
	kms := newTransit()
	defer kms.Close()
	at := e.site("a", kms)
	e.init(at, newKey(), newKey())
	do := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	do(e.hmacsvc())
	do(e.vaultsvc())
	do(e.tokenize())
	if _, err := e.ask(card(1), card(2), card(3)); err != nil {
		t.Fatal(err)
	}
	do(e.change("add", "-kind", "dek", "-kind", "k_index", "-custodian", at.custo))
	mark := lastLines(e.must(e.rotate("watermark")))
	do(e.hmacsvc())
	do(e.vaultsvc())
	do(e.tokenize("-dual-write-table", "pan_index_v2", "-dual-write-key-version", "2"))
	e.must(e.rotate("build", "-k2-version", "2", "-watermark", mark))
	e.stop("tokenize")

	rotateDEK := func() error {
		_, err := e.run("vaultsvc", "-dsn-file", e.path("dsn"), "-key-set", e.set(), "-current-dek", "2", "-rotate-dek", "-rotate-operator", "test", unprotected)
		return err
	}
	remove := func(key string) error { _, err := e.keySet("remove", "-key", key); return err }
	marks := func() any { return e.sql("SELECT count(*) FROM key_version WHERE retired") }
	// refused runs a step with the standby paused, and then with it back.
	step := func(name string, f func() error) {
		t.Helper()
		docker("pause")
		began := time.Now()
		err := f()
		docker("unpause")
		if err == nil || !strings.Contains(err.Error(), "synchronous") {
			t.Fatalf("%s, without the standby: %v", name, err)
		}
		if took := time.Since(began); took > 30*time.Second {
			t.Errorf("%s waited %s for a standby that was not there", name, took)
		}
		if n := marks(); n != int64(0) && name != "remove k_index" {
			t.Fatalf("%s marked %d keys", name, n)
		}
		// It connects again by itself, and has to show that it follows.
		for range 30 {
			if err = f(); err == nil || !strings.Contains(err.Error(), "synchronous") {
				break
			}
			time.Sleep(time.Second)
		}
		if err != nil {
			t.Fatalf("%s, with the standby back: %v", name, err)
		}
	}
	phase := func(name string, args ...string) func() error {
		return func() error {
			_, err := e.rotate(name, append([]string{"-k2-version", strconv.Itoa(2)}, args...)...)
			return err
		}
	}
	step("swap", phase("swap", "-sample", "3"))
	step("drop-v1", phase("drop-v1"))
	step("-rotate-dek", rotateDEK)
	step("remove dek", func() error { return remove("dek.1") })
	step("remove k_index", func() error { return remove("k_index.1") })
	do(e.hmacsvc())
	do(e.vaultsvc())
	do(e.tokenize())
	if _, err := e.ask(card(1), card(2), card(3), card(4)); err != nil {
		t.Error(err)
	}
}
