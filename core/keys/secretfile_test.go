package keys

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func secretAt(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadSecretFileTrims(t *testing.T) {
	b, err := ReadSecretFile(secretAt(t, "s.abc123\n", 0o400))
	if err != nil || string(b) != "s.abc123" {
		t.Fatalf("got %q, %v", b, err)
	}
}

func TestReadSecretFileRefusesGroupOrWorld(t *testing.T) {
	for _, mode := range []os.FileMode{0o640, 0o644, 0o604, 0o444, 0o660} {
		if _, err := ReadSecretFile(secretAt(t, "x", mode)); !errors.Is(err, ErrSecretFilePermissions) {
			t.Errorf("mode %04o: err = %v, want ErrSecretFilePermissions", mode, err)
		}
	}
}

func TestReadSecretFileFollowsSymlinkToTarget(t *testing.T) {
	target := secretAt(t, "x", 0o644)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(link); !errors.Is(err, ErrSecretFilePermissions) {
		t.Fatalf("err = %v; the target's mode is the one that matters", err)
	}
	if err := os.Chmod(target, 0o400); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadSecretFile(link); err != nil || string(b) != "x" {
		t.Fatalf("got %q, %v", b, err)
	}
}

func TestReadSecretFileRefusesDirectory(t *testing.T) {
	if _, err := ReadSecretFile(t.TempDir()); err == nil {
		t.Fatal("a directory was read as a credential")
	}
}

var testSource = SecretSource{"test token", "ARTIO_TEST_TOKEN", "test-token"}

func TestResolveSecret(t *testing.T) {
	inlineWarned.Clear()
	file := secretAt(t, "from-file\n", 0o600)

	v, warn, err := ResolveSecret(testSource, "", file, false)
	if err != nil || v != "from-file" || warn != "" {
		t.Fatalf("file: %q %q %v", v, warn, err)
	}
	v, warn, err = ResolveSecret(testSource, "inline", "", false)
	if err != nil || v != "inline" || warn == "" {
		t.Fatalf("inline: %q %q %v; want the value and a warning", v, warn, err)
	}
	if _, _, err := ResolveSecret(testSource, "inline", file, false); !errors.Is(err, ErrSecretTwice) {
		t.Fatalf("both: err = %v, want ErrSecretTwice", err)
	}
	if v, warn, err := ResolveSecret(testSource, "", "", false); v != "" || warn != "" || err != nil {
		t.Fatalf("neither: %q %q %v", v, warn, err)
	}
	if _, _, err := ResolveSecret(testSource, "", secretAt(t, "x", 0o644), false); !errors.Is(err, ErrSecretFilePermissions) {
		t.Fatalf("readable file: err = %v", err)
	}
}

func TestResolveSecretWarnsOnceAndNamesTheVariable(t *testing.T) {
	inlineWarned.Clear()
	t.Setenv(testSource.Env, "tok-value")
	_, warn, err := ResolveSecret(testSource, "tok-value", "", false)
	if err != nil || warn == "" {
		t.Fatalf("first read: %q, %v; want a warning", warn, err)
	}
	if !strings.Contains(warn, "ARTIO_TEST_TOKEN (test token) was read from the environment") ||
		!strings.Contains(warn, "ARTIO_TEST_TOKEN_FILE") {
		t.Errorf("warning should name the variable and recommend its _FILE: %s", warn)
	}
	if strings.Contains(warn, "tok-value") {
		t.Error("the warning echoed the credential")
	}
	if v, warn, err := ResolveSecret(testSource, "tok-value", "", false); err != nil || v != "tok-value" || warn != "" {
		t.Fatalf("second read: %q %q %v; want the value and no second warning", v, warn, err)
	}
}

func TestResolveSecretNamesTheFlagWhenNotFromTheEnvironment(t *testing.T) {
	inlineWarned.Clear()
	_, warn, _ := ResolveSecret(testSource, "from-flag", "", false)
	if !strings.Contains(warn, "-test-token") || !strings.Contains(warn, "command line") {
		t.Errorf("warning should name the flag: %s", warn)
	}
}

func TestResolveSecretStrict(t *testing.T) {
	inlineWarned.Clear()
	t.Setenv(testSource.Env, "tok-value")
	_, _, err := ResolveSecret(testSource, "tok-value", "", true)
	if !errors.Is(err, ErrSecretInline) {
		t.Fatalf("env under strict: err = %v, want ErrSecretInline", err)
	}
	if !strings.Contains(err.Error(), "ARTIO_TEST_TOKEN is set") ||
		!strings.Contains(err.Error(), "ARTIO_TEST_TOKEN_FILE") || strings.Contains(err.Error(), "tok-value") {
		t.Errorf("refusal should name the variable, ask for its _FILE, not echo it: %v", err)
	}
	file := secretAt(t, "from-file", 0o400)
	if _, _, err := ResolveSecret(testSource, "tok-value", file, true); !errors.Is(err, ErrSecretTwice) {
		t.Fatalf("both under strict: err = %v, want ErrSecretTwice", err)
	}
	if v, warn, err := ResolveSecret(testSource, "", file, true); err != nil || v != "from-file" || warn != "" {
		t.Fatalf("file under strict: %q %q %v", v, warn, err)
	}
}

// Strict is the default: only the opt-in turns it off, the old strict switch
// still parses and wins when both are set, and a value that is not a boolean
// is an error.
func TestSecretFilesRequired(t *testing.T) {
	for _, c := range []struct {
		requireEnv, allowEnv   string
		requireFlag, allowFlag bool
		want, err              bool
	}{
		{"", "", false, false, true, false},      // the default refuses
		{"", "", false, true, false, false},      // -allow-env-secrets
		{"", "1", false, false, false, false},    // ARTIO_ALLOW_ENV_SECRETS=1
		{"", "yes", false, false, false, false},  //
		{"", "0", false, false, true, false},     // opt-in off is the default
		{"", "", true, false, true, false},       // -require-secret-files: a no-op alias
		{"1", "", false, false, true, false},     // ARTIO_REQUIRE_SECRET_FILES=1: likewise
		{"0", "", false, false, true, false},     // =0 does not opt out
		{"", "", true, true, true, false},        // both flags: the stricter wins
		{"1", "1", false, false, true, false},    // both variables: likewise
		{"on", "", false, true, true, false},     // mixed: likewise
		{"", "maybe", false, false, false, true}, // unrecognisable opt-in
		{"maybe", "", false, true, false, true},  // unrecognisable alias
	} {
		t.Setenv(RequireSecretFilesEnv, c.requireEnv)
		t.Setenv(AllowEnvSecretsEnv, c.allowEnv)
		got, err := SecretFilesRequired(c.requireFlag, c.allowFlag)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("require=%q/%v allow=%q/%v: got %v, %v; want %v, err %v",
				c.requireEnv, c.requireFlag, c.allowEnv, c.allowFlag, got, err, c.want, c.err)
		}
		if err != nil && !strings.Contains(err.Error(), "is not a boolean") {
			t.Errorf("error should say the value is not a boolean: %v", err)
		}
	}
	// The deprecated form is the same resolution without the opt-in flag.
	t.Setenv(RequireSecretFilesEnv, "")
	t.Setenv(AllowEnvSecretsEnv, "")
	if got, err := RequireSecretFiles(false); !got || err != nil {
		t.Errorf("RequireSecretFiles(false) = %v, %v; strict is the default", got, err)
	}
	t.Setenv(AllowEnvSecretsEnv, "1")
	if got, err := RequireSecretFiles(false); got || err != nil {
		t.Errorf("RequireSecretFiles(false) with the opt-in = %v, %v", got, err)
	}
}

// The refusal says exactly what to do: which variable, which _FILE, and the
// opt-in for an operator who cannot provide a file.
func TestResolveSecretDefaultRefusalNamesFileAndOptIn(t *testing.T) {
	inlineWarned.Clear()
	t.Setenv(RequireSecretFilesEnv, "")
	t.Setenv(AllowEnvSecretsEnv, "")
	strict, err := SecretFilesRequired(false, false)
	if err != nil || !strict {
		t.Fatalf("default: %v, %v", strict, err)
	}
	t.Setenv(testSource.Env, "tok-value")
	_, _, err = ResolveSecret(testSource, "tok-value", "", strict)
	if !errors.Is(err, ErrSecretInline) {
		t.Fatalf("err = %v, want ErrSecretInline", err)
	}
	for _, want := range []string{"ARTIO_TEST_TOKEN is set in the environment", "ARTIO_TEST_TOKEN_FILE",
		"-allow-env-secrets", "ARTIO_ALLOW_ENV_SECRETS=1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "tok-value") {
		t.Error("the refusal echoed the credential")
	}
	// A flag is named as a flag.
	_, _, err = ResolveSecret(testSource, "from-flag", "", strict)
	if err == nil || !strings.Contains(err.Error(), "-test-token is set on the command line") ||
		!strings.Contains(err.Error(), "-test-token-file") {
		t.Errorf("flag refusal: %v", err)
	}
}

// Opted in, the inline value is used, with one warning naming the opt-in.
func TestResolveSecretOptInWarns(t *testing.T) {
	inlineWarned.Clear()
	t.Setenv(RequireSecretFilesEnv, "")
	t.Setenv(AllowEnvSecretsEnv, "1")
	strict, err := SecretFilesRequired(false, false)
	if err != nil || strict {
		t.Fatalf("opted in: %v, %v", strict, err)
	}
	t.Setenv(testSource.Env, "tok-value")
	v, warn, err := ResolveSecret(testSource, "tok-value", "", strict)
	if err != nil || v != "tok-value" {
		t.Fatalf("%q %v", v, err)
	}
	if !strings.Contains(warn, "ARTIO_TEST_TOKEN_FILE") || !strings.Contains(warn, "-allow-env-secrets") {
		t.Errorf("warning should name the _FILE and the opt-in: %s", warn)
	}
}

// The file form is read in the default mode, without a warning.
func TestResolveSecretFileWinsByDefault(t *testing.T) {
	inlineWarned.Clear()
	t.Setenv(RequireSecretFilesEnv, "")
	t.Setenv(AllowEnvSecretsEnv, "")
	strict, _ := SecretFilesRequired(false, false)
	file := secretAt(t, "from-file\n", 0o400)
	if v, warn, err := ResolveSecret(testSource, "", file, strict); err != nil || v != "from-file" || warn != "" {
		t.Fatalf("file by default: %q %q %v", v, warn, err)
	}
}

func TestProviderStrictRefusesInlineToken(t *testing.T) {
	_, err := NewProvider(t.Context(), ProviderConfig{
		VaultAddress: "http://127.0.0.1:1", Token: "tok", RequireSecretFiles: true,
	})
	if !errors.Is(err, ErrSecretInline) {
		t.Fatalf("err = %v, want ErrSecretInline", err)
	}
}

// The provider applies the same check to the AppRole secret_id file, which
// it used to read without one.
func TestProviderRefusesReadableSecretIDFile(t *testing.T) {
	_, err := NewProvider(t.Context(), ProviderConfig{
		VaultAddress: "http://127.0.0.1:1", RoleID: "r",
		SecretIDFile: secretAt(t, "sid", 0o644),
	})
	if !errors.Is(err, ErrSecretFilePermissions) {
		t.Fatalf("err = %v, want ErrSecretFilePermissions", err)
	}
}

func TestUnsetSecretEnv(t *testing.T) {
	t.Setenv("ARTIO_TEST_SECRET", "x")
	UnsetSecretEnv("ARTIO_TEST_SECRET")
	if _, ok := os.LookupEnv("ARTIO_TEST_SECRET"); ok {
		t.Fatal("still set")
	}
}
