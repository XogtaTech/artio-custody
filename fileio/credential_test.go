package fileio

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const credEnv = "ARTIO_TEST_FILEIO_CREDENTIAL"

func credFile(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolveCredentialFromFile(t *testing.T) {
	for _, strict := range []bool{false, true} {
		v, warn, err := ResolveCredential(credEnv, "", credFile(t, "c-1\n", 0o400), strict)
		if err != nil || v != "c-1" || warn != "" {
			t.Fatalf("strict=%v: %q %q %v", strict, v, warn, err)
		}
	}
	if _, _, err := ResolveCredential(credEnv, "", credFile(t, "c", 0o644), false); err == nil {
		t.Fatal("a group/world readable credential file was accepted")
	}
}

func TestResolveCredentialInlineWarnsAndUnsets(t *testing.T) {
	t.Setenv(credEnv, "c-value")
	v, warn, err := ResolveCredential(credEnv, "c-value", "", false)
	if err != nil || v != "c-value" {
		t.Fatalf("%q %v", v, err)
	}
	if !strings.Contains(warn, credEnv+" was read from the environment") ||
		!strings.Contains(warn, credEnv+"_FILE") || strings.Contains(warn, "c-value") {
		t.Errorf("warning should name the variable, recommend its _FILE, not echo it: %s", warn)
	}
	if _, ok := os.LookupEnv(credEnv); ok {
		t.Error("the credential is still in the environment")
	}
}

func TestResolveCredentialStrict(t *testing.T) {
	t.Setenv(credEnv, "c-value")
	_, _, err := ResolveCredential(credEnv, "c-value", "", true)
	if !errors.Is(err, ErrCredentialInline) || !strings.Contains(err.Error(), credEnv+" is set") ||
		strings.Contains(err.Error(), "c-value") {
		t.Fatalf("err = %v, want a refusal naming %s", err, credEnv)
	}
	t.Setenv(credEnv, "c-value")
	if _, _, err := ResolveCredential(credEnv, "c-value", credFile(t, "c", 0o400), true); !errors.Is(err, ErrCredentialTwice) {
		t.Fatalf("both: err = %v, want ErrCredentialTwice", err)
	}
	if _, _, err := ResolveCredential(credEnv, "from-flag", "", true); !errors.Is(err, ErrCredentialInline) ||
		!strings.Contains(err.Error(), "-credential is set") {
		t.Fatalf("flag under strict: err = %v", err)
	}
}
