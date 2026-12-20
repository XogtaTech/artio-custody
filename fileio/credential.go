package fileio

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// The file commands hold one secret: the bearer credential for the endpoint
// they call. It is read the way the services read theirs (core/keys): from an
// owner-only file; inline (environment or -credential) is refused by default,
// and accepted with a warning only under -allow-env-secrets or
// ARTIO_ALLOW_ENV_SECRETS=1. -require-secret-files and
// ARTIO_REQUIRE_SECRET_FILES still parse, as aliases of the default, and win
// when set alongside the opt-in. It is reimplemented here rather than
// imported because these binaries import only fileio and the standard
// library — the parser holding no key is enforced by the import graph, and
// core/keys is where the key code lives.

// These names match core/keys and Artio Keyring.
const (
	AllowEnvSecretsEnv     = "ARTIO_ALLOW_ENV_SECRETS" // #nosec G101 -- the name of the opt-in variable, not a credential
	AllowEnvSecretsFlag    = "allow-env-secrets"
	RequireSecretFilesEnv  = "ARTIO_REQUIRE_SECRET_FILES" // #nosec G101 -- the name of the enforcement variable, not a credential
	RequireSecretFilesFlag = "require-secret-files"
)

// AllowEnvSecretsUsage and RequireSecretFilesUsage are the two flags' help
// text.
const (
	AllowEnvSecretsUsage = "accept the credential inline (environment or -credential), with a " +
		"warning; by default it must come from -credential-file (or " + AllowEnvSecretsEnv + "=1)"
	RequireSecretFilesUsage = "refuse the credential inline; this is the default, and the flag is " +
		"kept so existing command lines still work. Set with -" + AllowEnvSecretsFlag + ", it wins"
)

// ErrCredentialInline means the credential was supplied inline and inline
// secrets were not allowed.
var ErrCredentialInline = errors.New("the credential was supplied inline, and secrets are read from files by default")

// ErrCredentialTwice means the credential was supplied both inline and as a file.
var ErrCredentialTwice = errors.New("the credential was given both inline and as a file")

// envSwitch reads a boolean switch: unset or empty is not set; 1, t, true,
// yes, on are true; 0, f, false, no, off false; anything else an error.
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

// SecretFilesRequired resolves strict mode: on by default, off only with
// -allow-env-secrets or AllowEnvSecretsEnv, and on again when
// -require-secret-files or RequireSecretFilesEnv is also set. A value that is
// not a boolean is an error.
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

// RequireSecretFiles is SecretFilesRequired without the opt-in flag.
//
// Deprecated: use SecretFilesRequired.
func RequireSecretFiles(flagValue bool) (bool, error) {
	return SecretFilesRequired(flagValue, false)
}

// ResolveCredential returns the credential named by env (the variable) and
// -credential / -credential-file: the file's contents when file is set,
// otherwise inline. Both set is refused. Inline under requireFiles (the
// default, see SecretFilesRequired) is refused naming where it came from, the
// file form and the opt-in; otherwise it is returned with a warning for the
// caller to print. Neither the error nor the warning contains the value. The
// variable env is removed from the process environment once read.
func ResolveCredential(env, inline, file string, requireFiles bool) (value, warning string, err error) {
	defer os.Unsetenv(env)
	form := "-credential"
	where := "the command line, where anything that can list processes"
	setWhere := "on the command line"
	if v, ok := os.LookupEnv(env); ok && v == inline {
		form = env
		where = "the environment, where anything that can read this process's environment"
		setWhere = "in the environment"
	}
	fileForms := env + "_FILE (or -credential-file)"
	switch {
	case file != "" && inline != "":
		return "", "", fmt.Errorf("%w: %s or -credential, and %s", ErrCredentialTwice, env, fileForms)
	case file != "":
		b, err := readCredentialFile(file)
		if err != nil {
			return "", "", err
		}
		return string(b), "", nil
	case inline != "":
		if requireFiles {
			return "", "", fmt.Errorf("%w: %s is set %s; put the credential in a file only you can "+
				"read (mode 0400) and set %s to its path instead, or opt in to inline secrets with "+
				"-%s (or %s=1)", ErrCredentialInline, form, setWhere, fileForms, AllowEnvSecretsFlag, AllowEnvSecretsEnv)
		}
		return inline, fmt.Sprintf("%s was read from %s can read it too; set %s naming an "+
			"owner-only file instead (the inline form is accepted only because -%s or %s=1 is set)",
			form, where, fileForms, AllowEnvSecretsFlag, AllowEnvSecretsEnv), nil
	}
	return "", "", nil
}

// readCredentialFile reads an owner-only credential file, trimmed.
func readCredentialFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator's -credential-file or its _FILE variable; the checks below refuse anything but an owner-only regular file
	if err != nil {
		return nil, fmt.Errorf("credential file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("credential file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("credential file %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 && runtime.GOOS != "windows" {
		return nil, fmt.Errorf("credential file %s is mode %04o; make it 0400 or 0600, owned by "+
			"the user running this command", path, perm)
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("credential file: %w", err)
	}
	return bytes.TrimSpace(b), nil
}
