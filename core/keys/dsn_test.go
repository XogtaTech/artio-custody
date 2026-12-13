package keys

import (
	"errors"
	"strings"
	"testing"
)

func TestDSNHasPassword(t *testing.T) {
	for dsn, want := range map[string]bool{
		"postgres://tok:pw@db:5432/tokenization?sslmode=disable":          true,
		"postgresql://tok:@db/tokenization":                               true, // empty, but present
		"postgres://tok@db/tokenization?password=pw":                      true,
		"postgres://tok@db/tokenization?sslmode=verify-full":              false,
		"postgres://tok@db/tokenization?passfile=/etc/xogta/pgpass":       false,
		"postgres:///tokenization?host=/run/postgresql":                   false,
		"postgres://tok:p%zz@db/x":                                        true, // unparseable: assume so
		"host=db user=tok password=pw dbname=tokenization":                true,
		"host=db user=tok password = pw":                                  true,
		"password=pw host=db":                                             true,
		"host=db user=tok dbname=tokenization passfile=/etc/xogta/pgpass": false,
		"host=db user=tok sslpassword=x":                                  false,
	} {
		if got := DSNHasPassword(dsn); got != want {
			t.Errorf("DSNHasPassword(%q) = %v, want %v", dsn, got, want)
		}
	}
}

func TestResolveDSN(t *testing.T) {
	src := SecretSource{"test DSN", "ARTIO_TEST_DSN", "test-dsn"}
	const withPW = "postgres://tok:s3cret@db/tokenization"
	const noPW = "postgres://tok@db/tokenization?passfile=/etc/pgpass"

	// No password inline: configuration, in either mode, without a warning.
	for _, strict := range []bool{false, true} {
		inlineWarned.Clear()
		if v, warn, err := ResolveDSN(src, noPW, "", strict); err != nil || v != noPW || warn != "" {
			t.Fatalf("no password, strict=%v: %q %q %v", strict, v, warn, err)
		}
	}

	// A password inline: warned about, once, without the DSN.
	inlineWarned.Clear()
	t.Setenv(src.Env, withPW)
	v, warn, err := ResolveDSN(src, withPW, "", false)
	if err != nil || v != withPW || !strings.Contains(warn, "ARTIO_TEST_DSN_FILE") {
		t.Fatalf("password inline: %q %q %v; want the DSN and a warning naming the _FILE form", v, warn, err)
	}
	if strings.Contains(warn, "s3cret") {
		t.Error("the warning echoed the DSN's password")
	}

	// ...and refused under strict mode, naming the variable.
	_, _, err = ResolveDSN(src, withPW, "", true)
	if !errors.Is(err, ErrSecretInline) || !strings.Contains(err.Error(), "ARTIO_TEST_DSN is set") ||
		strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("password inline, strict: err = %v", err)
	}

	// From a file: accepted in strict mode, the file's mode checked.
	file := secretAt(t, withPW+"\n", 0o400)
	if v, warn, err := ResolveDSN(src, "", file, true); err != nil || v != withPW || warn != "" {
		t.Fatalf("file, strict: %q %q %v", v, warn, err)
	}
	if _, _, err := ResolveDSN(src, "", secretAt(t, withPW, 0o644), true); !errors.Is(err, ErrSecretFilePermissions) {
		t.Fatalf("readable file: err = %v", err)
	}

	// Both given is refused, even when the inline one has no password.
	if _, _, err := ResolveDSN(src, noPW, file, false); !errors.Is(err, ErrSecretTwice) {
		t.Fatalf("both: err = %v, want ErrSecretTwice", err)
	}
}
