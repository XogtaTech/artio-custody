package transfer

import (
	"os"

	"github.com/xogtatech/cloudcopy/internal/vault"
)

// minimalEnv builds the minimum environment passed to azcopy subprocesses.
// Only HOME, PATH, LANG, and optionally AZCOPY_SPA_CLIENT_SECRET are included.
// This prevents accidental credential leakage via inherited parent environment.
func minimalEnv(creds *vault.Credentials) []string {
	env := []string{
		"HOME=" + os.Getenv("HOME"),
		"LANG=en_US.UTF-8",
	}
	if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	if creds.Type == vault.CredServicePrincipal {
		if s, err := creds.SPClientSecretString(); err == nil {
			env = append(env, "AZCOPY_SPA_CLIENT_SECRET="+s)
		}
	}
	return env
}
