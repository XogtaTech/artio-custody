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
// owner-only file preferred, inline (environment or -credential) accepted with
// a warning, inline refused under -require-secret-files or
// ARTIO_REQUIRE_SECRET_FILES=1. It is reimplemented here rather than imported
// because these binaries import only fileio and the standard library — the
// parser holding no key is enforced by the import graph, and core/keys is
// where the key code lives.

// RequireSecretFilesEnv and RequireSecretFilesFlag match core/keys and Artio
// Keyring.
const (
	RequireSecretFilesEnv  = "ARTIO_REQUIRE_SECRET_FILES"
	RequireSecretFilesFlag = "require-secret-files"
)

// ErrCredentialInline means the credential was supplied inline while secret
// files are required.
var ErrCredentialInline = errors.New("secret files are required, and the credential was supplied inline")

// ErrCredentialTwice means the credential was supplied both inline and as a file.
var ErrCredentialTwice = errors.New("the credential was given both inline and as a file")

// RequireSecretFiles resolves strict mode from the flag and
// RequireSecretFilesEnv; a value that is not a boolean is an error.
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

// ResolveCredential returns the credential named by env (the variable) and
// -credential / -credential-file: the file's contents when file is set,
// otherwise inline. Both set is refused. Inline under requireFiles is refused
// naming where it came from; otherwise it is returned with a warning for the
// caller to print. Neither the error nor the warning contains the value. The
// variable env is removed from the process environment once read.
func ResolveCredential(env, inline, file string, requireFiles bool) (value, warning string, err error) {
	defer os.Unsetenv(env)
	form := "-credential"
	where := "the command line, where anything that can list processes"
	if v, ok := os.LookupEnv(env); ok && v == inline {
		form = env
		where = "the environment, where anything that can read this process's environment"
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
			return "", "", fmt.Errorf("%w: %s is set; put the credential in a file only you can "+
				"read (mode 0400) and set %s instead", ErrCredentialInline, form, fileForms)
		}
		return inline, fmt.Sprintf("%s was read from %s can read it too; set %s naming an "+
			"owner-only file instead (-%s or %s=1 refuses the inline form)",
			form, where, fileForms, RequireSecretFilesFlag, RequireSecretFilesEnv), nil
	}
	return "", "", nil
}

// readCredentialFile reads an owner-only credential file, trimmed.
func readCredentialFile(path string) ([]byte, error) {
	f, err := os.Open(path)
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
