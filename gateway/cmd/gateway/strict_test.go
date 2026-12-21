package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The gateway's own config files are decoded strictly: a misspelt key is an
// error naming it, never a setting silently left at its zero value.
func TestConfigFilesAreStrict(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cred := strings.Repeat("c", 32)
	if _, err := loadPrincipals(write("ok.json", `{"`+cred+`": {"name": "app", "capabilities": ["api:lookup"], "max_rows": 10}}`)); err != nil {
		t.Fatalf("a good principal table: %v", err)
	}
	_, err := loadPrincipals(write("typo.json", `{"`+cred+`": {"name": "app", "capabilities": ["api:lookup"], "max_row": 10}}`))
	if err == nil || !strings.Contains(err.Error(), "max_row") {
		t.Fatalf("a misspelt key: %v", err)
	}
	if _, err := loadPrincipals(write("cap.json", `{"`+cred+`": {"name": "app", "capabilities": ["api:lookups"]}}`)); err == nil ||
		!strings.Contains(err.Error(), "api:lookups") {
		t.Fatalf("an unknown capability: %v", err)
	}
	_, _, err = loadUpstreamCredentials(write("up.json", `{"tokenize": "a", "vault": "b", "vualt": "c"}`))
	if err == nil || !strings.Contains(err.Error(), "vualt") {
		t.Fatalf("a misspelt upstream credential key: %v", err)
	}
}
