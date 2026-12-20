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
// the tokenize service's store credential — are read from files: owned by the
// service user, mode 0400 or 0600, as Docker and Kubernetes secrets and
// systemd's LoadCredential= deliver them. A credential in an environment
// variable is visible to anything that can read the process environment, and a
// credential on the command line to anything that can list processes.
//
// So a credential supplied inline is refused by default: it is a startup error
// that names the variable or flag and asks for the file form. An operator who
// cannot provide a file opts in with -allow-env-secrets, or
// ARTIO_ALLOW_ENV_SECRETS=1 in the environment (the name every Artio component
// honours); the inline value is then accepted, and the services warn once per
// credential that it was. -require-secret-files and ARTIO_REQUIRE_SECRET_FILES
// still parse, as aliases of the default; set alongside the opt-in, they win.

// ErrSecretFilePermissions means a credential file is accessible to group or
// other.
var ErrSecretFilePermissions = errors.New("keys: secret file is accessible to group or other")

// ErrSecretTwice means a credential was given both inline and as a file.
var ErrSecretTwice = errors.New("keys: a credential was given both inline and as a file")

// ErrSecretInline means a credential was supplied inline — in an environment
// variable or on the command line — and inline secrets were not allowed.
var ErrSecretInline = errors.New("keys: a credential was supplied inline, and secrets are read from files by default")

// AllowEnvSecretsEnv is the environment opt-in to inline credentials,
// equivalent to the -allow-env-secrets flag. Every Artio component honours
// the same name.
const AllowEnvSecretsEnv = "ARTIO_ALLOW_ENV_SECRETS" // #nosec G101 -- the name of the opt-in variable, not a credential

// AllowEnvSecretsFlag is the opt-in flag's name, without its dash, every
// service and command that reads a credential accepts.
const AllowEnvSecretsFlag = "allow-env-secrets"

// AllowEnvSecretsUsage is that flag's help text.
const AllowEnvSecretsUsage = "accept a credential supplied inline (environment variable or " +
	"command-line flag), with a warning; by default each must come from its _FILE / -file form " +
	"(or " + AllowEnvSecretsEnv + "=1)"

// RequireSecretFilesEnv is the environment switch that once turned strict mode
// on. Strict is now the default, so it is an alias of it; set together with
// AllowEnvSecretsEnv, it wins. Artio Keyring honours the same name.
const RequireSecretFilesEnv = "ARTIO_REQUIRE_SECRET_FILES" // #nosec G101 -- the name of the enforcement variable, not a credential

// RequireSecretFilesFlag is the flag name, without its dash, of the strict
// switch, kept so that existing command lines still parse.
const RequireSecretFilesFlag = "require-secret-files"

// RequireSecretFilesUsage is that flag's help text.
const RequireSecretFilesUsage = "refuse a credential supplied inline; this is the default, and the " +
	"flag is kept so existing command lines still work. Set with -" + AllowEnvSecretsFlag +
	", it wins (or " + RequireSecretFilesEnv + "=1)"

// envSwitch reads a boolean switch from the environment: unset or empty is not
// set; 1, t, true, yes, on are true; 0, f, false, no, off are false. Anything
// else is an error rather than a guess.
func envSwitch(name string) (bool, error) {
	v := strings.TrimSpace(os.Getenv(name))
	switch strings.ToLower(v) {
	case "":
		return false, nil
	case "yes", "on":
		return true, nil
	case "no", "off":
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s=%q is not a boolean; use 1 or 0", name, v)
	}
	return b, nil
}

// SecretFilesRequired resolves strict mode from the two flags and their
// environment forms. Strict is the default; only -allow-env-secrets or
// AllowEnvSecretsEnv turns it off, and -require-secret-files or
// RequireSecretFilesEnv, when also set, keeps it on. A value of either
// variable that is not a boolean is an error rather than a silent default.
func SecretFilesRequired(requireFlag, allowFlag bool) (bool, error) {
	requireEnv, err := envSwitch(RequireSecretFilesEnv)
	if err != nil {
		return false, err
	}
	allowEnv, err := envSwitch(AllowEnvSecretsEnv)
	if err != nil {
		return false, err
	}
	if requireFlag || requireEnv {
		return true, nil
	}
	return !(allowFlag || allowEnv), nil
}

// RequireSecretFiles is SecretFilesRequired without the opt-in flag: strict
// unless AllowEnvSecretsEnv opts in.
//
// Deprecated: use SecretFilesRequired, which also takes -allow-env-secrets.
func RequireSecretFiles(flagValue bool) (bool, error) {
	return SecretFilesRequired(flagValue, false)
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
	f, err := os.Open(path) // #nosec G304 -- a *_FILE variable or -*-file flag set by the operator; the mode and file-type checks below refuse anything but an owner-only regular file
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
// precedence, in either mode. With requireFiles (the default, see
// SecretFilesRequired), an inline value is refused, the error naming the
// variable or flag it came from, the file form to use and the opt-in. Without
// it the inline value is used and warning says so, for the caller to log — the first time only, per credential, so a credential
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
			where := "in the environment"
			if !fromEnv {
				where = "on the command line"
			}
			return "", "", fmt.Errorf("%w: %s is set %s; put the %s in a file owned by the "+
				"service user (mode 0400) and set %s to its path instead, or opt in to inline "+
				"secrets with -%s (or %s=1)",
				ErrSecretInline, form, where, src.Name, src.fileForms(), AllowEnvSecretsFlag, AllowEnvSecretsEnv)
		}
		if _, seen := inlineWarned.LoadOrStore(src.Env, true); seen {
			return inline, "", nil
		}
		where := "the environment, where anything that can read this process's environment"
		if !fromEnv {
			where = "the command line, where anything that can list processes"
		}
		return inline, fmt.Sprintf("%s (%s) was read from %s can read it too; set %s naming an "+
			"owner-only file instead (the inline form is accepted only because -%s or %s=1 is set)",
			form, src.Name, where, src.fileForms(), AllowEnvSecretsFlag, AllowEnvSecretsEnv), nil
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
