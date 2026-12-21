package vaultsvc_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xogtatech/artio-custody/core/envelope"
	"github.com/xogtatech/artio-custody/vaultsvc"
)

// An export above the dual-approval threshold needs approvals from
// authenticated approvers: names in the request body are not approvals.
// Approvers record an approval of one export with their own credential; the
// export names the records, which match it exactly and are used up.
func TestExportApprovalsAreAuthenticated(t *testing.T) {
	pool := newPool(t)
	v := newVault(t, pool)
	tokens, _ := storeN(t, v, 3)
	_, pub := recipientKeyPair(t)
	_, otherPub := recipientKeyPair(t)
	auth, err := vaultsvc.NewStaticAuthorizer(map[string]vaultsvc.Principal{
		"exporter-cred": {Name: "exporter", Capabilities: []vaultsvc.Capability{vaultsvc.CapFetchBulk},
			MaxRows: 20_000, CDEAttested: true},
		"gateway-cred": {Name: "gateway", Capabilities: []vaultsvc.Capability{vaultsvc.CapFetchBulk, vaultsvc.CapExportGrantApprovals},
			MaxRows: 20_000, CDEAttested: true},
		"alice-cred":    {Name: "alice", Capabilities: []vaultsvc.Capability{vaultsvc.CapExportApprove}},
		"bob-cred":      {Name: "bob", Capabilities: []vaultsvc.Capability{vaultsvc.CapExportApprove}},
		"exporter-appr": {Name: "exporter", Capabilities: []vaultsvc.Capability{vaultsvc.CapExportApprove}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := vaultsvc.NewHandler(v, auth, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	store, err := vaultsvc.NewApprovalStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	h.SetExportApprovals(store)
	srv := httptest.NewServer(h.Routes())
	t.Cleanup(srv.Close)

	toks := make([]string, 10_001)
	for i := range toks {
		toks[i] = tokens[i%len(tokens)].String()
	}
	keyHex := hex.EncodeToString(pub.Bytes())
	export := func(cred string, extra map[string]any) int {
		body := map[string]any{"tokens": toks, "recipient_key": keyHex, "recipient_name": "processor"}
		for k, v := range extra {
			body[k] = v
		}
		status, _ := post(t, srv, "/v1/export", cred, body)
		return status
	}
	approve := func(cred string, mut func(map[string]any)) (int, string) {
		body := map[string]any{"requester": "exporter", "recipient_key": keyHex,
			"tokens_sha256": vaultsvc.ExportDigest(toks), "rows": len(toks), "ttl_seconds": 3600}
		if mut != nil {
			mut(body)
		}
		status, out := post(t, srv, "/v1/export/approvals", cred, body)
		id, _ := out["approval_id"].(string)
		return status, id
	}

	// Two typed names are not approvals.
	if status := export("exporter-cred", map[string]any{"approvals": []string{"alice", "bob"}}); status != http.StatusForbidden {
		t.Fatalf("export above the threshold on two typed names: %d", status)
	}
	// Approvals are made by approvers, for this export only.
	if status, _ := approve("exporter-cred", nil); status != http.StatusForbidden {
		t.Fatalf("a requester without the capability approved: %d", status)
	}
	if status, _ := approve("exporter-appr", nil); status != http.StatusForbidden {
		t.Fatalf("a requester approved its own export: %d", status)
	}
	_, a := approve("alice-cred", nil)
	_, b := approve("bob-cred", nil)
	_, a2 := approve("alice-cred", nil)
	_, wrongKey := approve("bob-cred", func(m map[string]any) { m["recipient_key"] = hex.EncodeToString(otherPub.Bytes()) })
	_, wrongList := approve("bob-cred", func(m map[string]any) { m["tokens_sha256"] = vaultsvc.ExportDigest(toks[:10]) })
	for name, ids := range map[string][]string{
		"one approver twice":      {a, a2},
		"for another key":         {a, wrongKey},
		"for another token list":  {a, wrongList},
		"an id that was not made": {a, "00000000000000000000000000000000"},
	} {
		if status := export("exporter-cred", map[string]any{"approval_ids": ids}); status != http.StatusForbidden {
			t.Errorf("%s: %d", name, status)
		}
	}
	if status := export("exporter-cred", map[string]any{"approval_ids": []string{a, b}}); status != http.StatusOK {
		t.Fatalf("two authenticated approvals: %d", status)
	}
	if status := export("exporter-cred", map[string]any{"approval_ids": []string{a, b}}); status != http.StatusForbidden {
		t.Fatalf("approvals used twice: %d", status)
	}
	// The gateway carries the reviewed grant's approvers.
	if status := export("gateway-cred", map[string]any{"approvals": []string{"alice", "bob"}}); status != http.StatusOK {
		t.Fatalf("gateway with the grant's approvers: %d", status)
	}
}

// The manifest names the recipient by its key's fingerprint, not by the
// caller's free-text name.
func TestExportManifestNamesTheRecipientKey(t *testing.T) {
	v := newVault(t, newPool(t))
	tokens, _ := storeN(t, v, 2)
	priv, pub := recipientKeyPair(t)
	var sink bytes.Buffer
	if _, err := v.Export(t.Context(), "settlement", vaultsvc.DefaultExportPolicy, vaultsvc.ExportRequest{
		Tokens: tokens, RecipientName: "the auditors", RecipientKey: pub,
	}, &sink); err != nil {
		t.Fatal(err)
	}
	m, err := envelope.Open(bytes.NewReader(sink.Bytes()), priv, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub.Bytes())
	if want := "sha256:" + hex.EncodeToString(sum[:]); m.Recipient != want || want != vaultsvc.RecipientFingerprint(pub) {
		raw, _ := json.Marshal(m)
		t.Fatalf("manifest %s, want recipient %s", raw, want)
	}
}

// A principal that can read card numbers has a row ceiling: zero is not
// "unlimited".
func TestFetchPrincipalNeedsARowCeiling(t *testing.T) {
	for name, p := range map[string]vaultsvc.Principal{
		"fetch":  {Name: "app", Capabilities: []vaultsvc.Capability{vaultsvc.CapFetch}, CDEAttested: true},
		"export": {Name: "exp", Capabilities: []vaultsvc.Capability{vaultsvc.CapFetchBulk}, CDEAttested: true},
	} {
		if _, err := vaultsvc.NewStaticAuthorizer(map[string]vaultsvc.Principal{"c": p}); err == nil {
			t.Errorf("%s: a principal with MaxRows 0 was accepted", name)
		}
		// Unlimited is a choice made in so many words.
		p.UnlimitedRows = true
		if _, err := vaultsvc.NewStaticAuthorizer(map[string]vaultsvc.Principal{"c": p}); err != nil {
			t.Errorf("%s with UnlimitedRows: %v", name, err)
		}
		if err := p.Authorize(p.Capabilities[0], 1_000_000); err != nil {
			t.Errorf("%s with UnlimitedRows: %v", name, err)
		}
		// A principal built without the table's check still fails closed.
		p.UnlimitedRows = false
		if err := p.Authorize(p.Capabilities[0], 1); !errors.Is(err, vaultsvc.ErrRowLimit) {
			t.Errorf("%s, MaxRows 0 at Authorize: %v", name, err)
		}
	}
}

// The digest an approval names an export by; fileexport -print-digest checks
// the same vector.
func TestExportDigestVector(t *testing.T) {
	got := vaultsvc.ExportDigest([]string{"00000000000000AA", "00000000000000bb"})
	if want := "a84bdab1144cfe9c1b783a11776096b294d89ed29746e01a74ece384d2f04567"; got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
}
