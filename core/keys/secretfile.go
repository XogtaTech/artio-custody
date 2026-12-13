package keys

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
)

// Credentials that unlock key material — a Vault token, an AppRole secret_id,
// the tokenize service's store credential — are read from files where the
// deployment can provide them: owned by the service user, mode 0400 or 0600,
// as Docker and Kubernetes secrets and systemd's LoadCredential= deliver
// them. A credential in an environment variable is visible to anything that
// can read the process environment, and a credential on the command line to
// anything that can list processes. Both still work, for compatibility; the
// services warn when they are used.

// ErrSecretFilePermissions means a credential file is accessible to group or
// other.
var ErrSecretFilePermissions = errors.New("keys: secret file is accessible to group or other")

// ErrSecretTwice means a credential was given both inline and as a file.
var ErrSecretTwice = errors.New("keys: a credential was given both inline and as a file")

// maxSecretFile bounds a credential file; a token is tens of bytes.
const maxSecretFile = 64 << 10

// ReadSecretFile reads a credential file, refusing one that is not a regular
// file or that group or other may read or write. Symbolic links are followed,
// as Kubernetes mounts secrets through one, and the target's mode is checked.
// Surrounding whitespace is trimmed. The caller should clear the result.
func ReadSecretFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("keys: reading secret file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("keys: reading secret file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("keys: secret file %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 && runtime.GOOS != "windows" {
		return nil, fmt.Errorf("%w: %s is mode %04o; make it 0400 or 0600, owned by the "+
			"service user", ErrSecretFilePermissions, path, perm)
	}
	if fi.Size() > maxSecretFile {
		return nil, fmt.Errorf("keys: secret file %s is %d bytes, more than a credential should be", path, fi.Size())
	}
	buf := make([]byte, fi.Size())
	n, err := f.Read(buf)
	if err != nil && n == 0 && fi.Size() > 0 {
		clear(buf)
		return nil, fmt.Errorf("keys: reading secret file: %w", err)
	}
	trimmed := bytes.TrimSpace(buf[:n])
	out := append([]byte(nil), trimmed...)
	clear(buf)
	return out, nil
}

// ResolveSecret returns the credential called name: the contents of file when
// file is set, otherwise inline. Setting both is refused rather than resolved
// by precedence. When the inline value is used, warning says so, for the
// caller to log.
func ResolveSecret(name, inline, file string) (value string, warning string, err error) {
	switch {
	case file != "" && inline != "":
		return "", "", fmt.Errorf("%w: %s", ErrSecretTwice, name)
	case file != "":
		b, err := ReadSecretFile(file)
		if err != nil {
			return "", "", fmt.Errorf("%s: %w", name, err)
		}
		defer clear(b)
		return string(b), "", nil
	case inline != "":
		return inline, fmt.Sprintf("%s was supplied inline (environment or command line), "+
			"where other processes on the host can read it; prefer the _FILE / -file form "+
			"naming an owner-only file", name), nil
	}
	return "", "", nil
}

// UnsetSecretEnv removes credential variables from this process's
// environment once they have been read, so that nothing it starts inherits
// them. It cannot scrub the copy in /proc/<pid>/environ, which is why the
// file form is the recommendation.
func UnsetSecretEnv(names ...string) {
	for _, n := range names {
		_ = os.Unsetenv(n)
	}
}
