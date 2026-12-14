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

func TestSecretFilesRequired(t *testing.T) {
	for _, c := range []struct {
		requireEnv, allowEnv   string
		requireFlag, allowFlag bool
		want, err              bool
	}{
		{"", "", false, false, true, false},      // the default refuses
		{"", "", false, true, false, false},      // -allow-env-secrets
		{"", "1", false, false, false, false},    // ARTIO_ALLOW_ENV_SECRETS=1
		{"0", "", false, false, true, false},     // the old switch at 0 does not opt out
		{"", "", true, true, true, false},        // both flags: the stricter wins
		{"1", "1", false, false, true, false},    // both variables: likewise
		{"", "maybe", false, false, false, true}, // unrecognisable
		{"maybe", "", false, false, false, true}, //
	} {
		t.Setenv(RequireSecretFilesEnv, c.requireEnv)
		t.Setenv(AllowEnvSecretsEnv, c.allowEnv)
		got, err := SecretFilesRequired(c.requireFlag, c.allowFlag)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("require=%q/%v allow=%q/%v: got %v, %v", c.requireEnv, c.requireFlag,
				c.allowEnv, c.allowFlag, got, err)
		}
	}
}

// The default refuses, and the refusal names the variable, its _FILE and the
// opt-in; opted in, the value is used with a warning naming the opt-in; the
// file is read in the default mode.
func TestResolveCredentialDefault(t *testing.T) {
	t.Setenv(RequireSecretFilesEnv, "")
	t.Setenv(AllowEnvSecretsEnv, "")
	strict, err := SecretFilesRequired(false, false)
	if err != nil || !strict {
		t.Fatalf("default: %v %v", strict, err)
	}
	t.Setenv(credEnv, "c-value")
	_, _, err = ResolveCredential(credEnv, "c-value", "", strict)
	if !errors.Is(err, ErrCredentialInline) {
		t.Fatalf("err = %v", err)
	}
	for _, want := range []string{credEnv + " is set in the environment", credEnv + "_FILE",
		"-allow-env-secrets", "ARTIO_ALLOW_ENV_SECRETS=1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal lacks %q: %v", want, err)
		}
	}

	if v, warn, err := ResolveCredential(credEnv, "", credFile(t, "c-file", 0o400), strict); err != nil ||
		v != "c-file" || warn != "" {
		t.Fatalf("file by default: %q %q %v", v, warn, err)
	}

	t.Setenv(AllowEnvSecretsEnv, "1")
	strict, _ = SecretFilesRequired(false, false)
	t.Setenv(credEnv, "c-value")
	v, warn, err := ResolveCredential(credEnv, "c-value", "", strict)
	if err != nil || v != "c-value" || !strings.Contains(warn, "-allow-env-secrets") {
		t.Fatalf("opted in: %q %q %v", v, warn, err)
	}
}
