package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The principal table is decoded strictly: a misspelt key or an unknown
// capability is refused, naming it.
func TestPrincipalsFileIsStrict(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := loadPrincipals(write("ok.json", `{"cred": {"Name": "gw", "Capabilities": ["vault:reveal-state"]}}`)); err != nil {
		t.Fatalf("a good table: %v", err)
	}
	_, err := loadPrincipals(write("typo.json", `{"cred": {"Name": "gw", "Capabilities": ["vault:fetch"], "MaxRow": 5, "CDEAttested": true}}`))
	if err == nil || !strings.Contains(err.Error(), "MaxRow") {
		t.Fatalf("a misspelt key: %v", err)
	}
	if _, err := loadPrincipals(write("cap.json", `{"cred": {"Name": "gw", "Capabilities": ["vault:fetch-bulk"]}}`)); err == nil ||
		!strings.Contains(err.Error(), "vault:fetch-bulk") {
		t.Fatalf("an unknown capability: %v", err)
	}
}
