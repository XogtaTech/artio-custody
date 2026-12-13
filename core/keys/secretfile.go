package keys

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Credentials that unlock key material — a Vault token, an AppRole secret_id,
// the tokenize service's store credential — are read from files where the
// deployment can provide them: owned by the service user, mode 0400 or 0600,
// as Docker and Kubernetes secrets and systemd's LoadCredential= deliver
// them. A credential in an environment variable is visible to anything that
// can read the process environment, and a credential on the command line to
// anything that can list processes. Both still work by default, for
// compatibility, and the services warn once per credential when they are used.
//
// Strict mode refuses them: with -require-secret-files, or
// ARTIO_REQUIRE_SECRET_FILES=1 in the environment (the name Artio Keyring
// honours too), a credential supplied inline is a startup error that names the
// variable or flag and asks for the file form.

// ErrSecretFilePermissions means a credential file is accessible to group or
// other.
var ErrSecretFilePermissions = errors.New("keys: secret file is accessible to group or other")

// ErrSecretTwice means a credential was given both inline and as a file.
var ErrSecretTwice = errors.New("keys: a credential was given both inline and as a file")

// ErrSecretInline means a credential was supplied inline — in an environment
// variable or on the command line — while secret files are required.
var ErrSecretInline = errors.New("keys: secret files are required, and a credential was supplied inline")

// RequireSecretFilesEnv is the environment switch for strict mode, equivalent
// to the -require-secret-files flag. Artio Keyring honours the same name.
const RequireSecretFilesEnv = "ARTIO_REQUIRE_SECRET_FILES"

// RequireSecretFilesFlag is the flag name, without its dash, every service
// and command that reads a credential accepts.
const RequireSecretFilesFlag = "require-secret-files"

// RequireSecretFilesUsage is that flag's help text.
const RequireSecretFilesUsage = "refuse a credential supplied inline (environment variable or " +
	"command-line flag): each must come from its _FILE / -file form (or " +
	RequireSecretFilesEnv + "=1)"

// RequireSecretFiles resolves strict mode: on when the flag is set, or when
// RequireSecretFilesEnv holds a true value (1, t, true, yes, on). A value that
// is not a boolean is an error rather than a silent "off".
func RequireSecretFiles(flagValue bool) (bool, error) {
	v := strings.TrimSpace(os.Getenv(RequireSecretFilesEnv))
	switch strings.ToLower(v) {
	case "":
		return flagValue, nil
	case "yes", "on":
		return true, nil
	case "no", "off":
		return flagValue, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s=%q is not a boolean; use 1 or 0", RequireSecretFilesEnv, v)
	}
	return flagValue || b, nil
}

// SecretSource names a credential and the forms it can be supplied in: the
// variable Env (file form Env_FILE) and the flag -Flag (file form -Flag-file).
type SecretSource struct {
	Name string // what it is, for messages: "Vault token"
	Env  string // VAULT_TOKEN
	Flag string // vault-token
}

// The credentials the services read.
var (
	VaultTokenSource      = SecretSource{"Vault token", "VAULT_TOKEN", "vault-token"}
	VaultSecretIDSource   = SecretSource{"AppRole secret_id", "VAULT_SECRET_ID", "vault-secret-id"}
	VaultCredentialSource = SecretSource{"vault credential", "VAULT_CREDENTIAL", "vault-credential"}
)

func (s SecretSource) fileForms() string {
	return fmt.Sprintf("%s_FILE (or -%s-file)", s.Env, s.Flag)
}

// inlineForm says which inline form was used: the variable when it holds the
// value, otherwise the flag, which is the only other way inline is set.
func (s SecretSource) inlineForm(inline string) (form string, fromEnv bool) {
	if v, ok := os.LookupEnv(s.Env); ok && v == inline {
		return s.Env, true
	}
	return "-" + s.Flag, false
}

// inlineWarned keeps the inline warning to one per credential per process.
var inlineWarned sync.Map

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

// ResolveSecret returns the credential src: the contents of file when file is
// set, otherwise inline. Setting both is refused rather than resolved by
// precedence, in either mode. With requireFiles, an inline value is refused,
// the error naming the variable or flag it came from and asking for the file
// form. Without it the inline value is used and warning says so, for the
// caller to log — the first time only, per credential, so a credential
// resolved twice is warned about once. Neither ever contains the value.
func ResolveSecret(src SecretSource, inline, file string, requireFiles bool) (value string, warning string, err error) {
	switch {
	case file != "" && inline != "":
		return "", "", fmt.Errorf("%w: %s (%s or -%s, and %s)",
			ErrSecretTwice, src.Name, src.Env, src.Flag, src.fileForms())
	case file != "":
		b, err := ReadSecretFile(file)
		if err != nil {
			return "", "", fmt.Errorf("%s: %w", src.Name, err)
		}
		defer clear(b)
		return string(b), "", nil
	case inline != "":
		form, fromEnv := src.inlineForm(inline)
		if requireFiles {
			return "", "", fmt.Errorf("%w: %s is set; put the %s in a file owned by the "+
				"service user (mode 0400) and set %s instead",
				ErrSecretInline, form, src.Name, src.fileForms())
		}
		if _, seen := inlineWarned.LoadOrStore(src.Env, true); seen {
			return inline, "", nil
		}
		where := "the environment, where anything that can read this process's environment"
		if !fromEnv {
			where = "the command line, where anything that can list processes"
		}
		return inline, fmt.Sprintf("%s (%s) was read from %s can read it too; set %s naming an "+
			"owner-only file instead (-%s or %s=1 refuses the inline form)",
			form, src.Name, where, src.fileForms(), RequireSecretFilesFlag, RequireSecretFilesEnv), nil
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
