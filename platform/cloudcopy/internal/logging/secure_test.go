package logging_test

import (
	"testing"
	"github.com/xogtatech/cloudcopy/internal/logging"
)

func TestRedact_SASToken(t *testing.T) {
	input := "https://acct.dfs.core.windows.net/raw?sv=2024-01-01&sig=abc123"
	got   := logging.Redact(input)
	if containsStr(got, "abc123") { t.Error("SAS token not redacted") }
	if !containsStr(got, logging.Redacted) { t.Error("REDACTED marker missing") }
}

func TestRedact_VaultToken(t *testing.T) {
	for _, token := range []string{"hvs.ABCDEF1234567", "hvb.ABCDEF1234"} {
		got := logging.Redact("login token=" + token)
		if containsStr(got, token) { t.Errorf("Vault token %q not redacted", token) }
	}
}

func TestRedact_BearerToken(t *testing.T) {
	got := logging.Redact("Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig")
	if containsStr(got, "eyJhbGciOiJSUzI1NiJ9") { t.Error("Bearer token not redacted") }
}

func TestRedact_ClientSecret(t *testing.T) {
	got := logging.Redact(`{"client_secret":"my-super-secret"}`)
	if containsStr(got, "my-super-secret") { t.Error("client_secret not redacted") }
}

func TestRedact_SasTokenJSON(t *testing.T) {
	got := logging.Redact(`{"sas_token":"?sv=2024-mock"}`)
	if containsStr(got, "?sv=2024-mock") { t.Error("sas_token JSON not redacted") }
}

func TestRedact_CleanString(t *testing.T) {
	clean := "Transferring files: source=/data status=OK bytes=4194304"
	if got := logging.Redact(clean); got != clean {
		t.Errorf("clean string modified: %q → %q", clean, got)
	}
}

func TestRedact_Empty(t *testing.T) {
	if got := logging.Redact(""); got != "" { t.Error("empty string should stay empty") }
}

func containsStr(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
