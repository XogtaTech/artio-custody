package keys

import (
	"errors"
	"os"
	"path/filepath"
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

func TestResolveSecret(t *testing.T) {
	file := secretAt(t, "from-file\n", 0o600)

	v, warn, err := ResolveSecret("token", "", file)
	if err != nil || v != "from-file" || warn != "" {
		t.Fatalf("file: %q %q %v", v, warn, err)
	}
	v, warn, err = ResolveSecret("token", "inline", "")
	if err != nil || v != "inline" || warn == "" {
		t.Fatalf("inline: %q %q %v; want the value and a warning", v, warn, err)
	}
	if _, _, err := ResolveSecret("token", "inline", file); !errors.Is(err, ErrSecretTwice) {
		t.Fatalf("both: err = %v, want ErrSecretTwice", err)
	}
	if v, warn, err := ResolveSecret("token", "", ""); v != "" || warn != "" || err != nil {
		t.Fatalf("neither: %q %q %v", v, warn, err)
	}
	if _, _, err := ResolveSecret("token", "", secretAt(t, "x", 0o644)); !errors.Is(err, ErrSecretFilePermissions) {
		t.Fatalf("readable file: err = %v", err)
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
