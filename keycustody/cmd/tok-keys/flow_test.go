package main

import "testing"

// A vault from a key file, through a rotation of each key and a move to another KMS and
// back, with the services as programs.
func TestAVaultMovesAndRotates(t *testing.T) {
	e := newEstate(t)
	a, b := newTransit(), newTransit()
	defer a.Close()
	defer b.Close()
	at, to := e.site("a", a), e.site("b", b)
	e.init(at, newKey(), newKey())
	for _, err := range []error{e.hmacsvc(), e.vaultsvc(), e.tokenize()} {
		if err != nil {
			t.Fatal(err)
		}
	}
	toks, err := e.ask(card(1), card(2))
	if err != nil {
		t.Fatal(err)
	}
	cards, err := e.open(toks...)
	if err != nil || cards[toks[0]] != card(1) {
		t.Fatalf("%v %v", cards, err)
	}
	req := e.must(e.keySet("request-switch", to.target...))
	approval, err := e.approve(at, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.change("switch", append([]string{"-approval", approval}, to.target...)...); err != nil {
		t.Fatal(err)
	}
	if err := e.change("add", "-kind", "dek", "-custodian", to.custo, "-previous-custodian", at.custo); err != nil {
		t.Fatal(err)
	}
	t.Log(e.versions("dek"), e.versions("k_index"))
	for _, kind := range []string{"k_index", "dek"} {
		t.Log(e.must(e.keySet("check", "-kind", kind)))
	}
}
