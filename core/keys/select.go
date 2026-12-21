package keys

import (
	"context"
	"errors"
	"log/slog"
)

// Choosing a key provider is the same decision in every process that holds a
// key, so it is made once here rather than three times in three main packages.

// ProviderConfig selects and configures a key source.
type ProviderConfig struct {
	// VaultAddress, when set, selects HashiCorp Vault. This is the deployed
	// configuration — section 11 puts custody and provisioning in Vault.
	VaultAddress string
	VaultMount   string
	VaultPrefix  string

	// RoleID and SecretID authenticate via AppRole. SecretIDFile is preferred
	// over SecretID: a secret on a command line is visible in the process
	// table to anything on the host, which for a process about to hold
	// k_index is a poor first impression.
	RoleID       string
	SecretID     string
	SecretIDFile string

	// Token is a static Vault token, for development and break-glass.
	// TokenFile is preferred, for the same reason as SecretIDFile.
	Token     string
	TokenFile string

	// VaultCACertFile is the CA that signed Vault's certificate. Vault's
	// chain and host name are always verified; there is no skip option.
	VaultCACertFile string

	// AllowLoopbackHTTP accepts an http VaultAddress to a loopback host, for
	// development; see VaultConfig.AllowLoopbackHTTP.
	AllowLoopbackHTTP bool

	// KeyFile selects the development file provider. Ignored when a Vault
	// address is set.
	KeyFile                   string
	AllowInsecureKeyFilePerms bool

	// RequireSecretFiles refuses SecretID and Token given inline: each must
	// come from its file. See ResolveSecret. The services set it from
	// SecretFilesRequired, which makes it true unless -allow-env-secrets or
	// ARTIO_ALLOW_ENV_SECRETS opts in; a caller building this by hand should
	// do the same rather than rely on the zero value.
	RequireSecretFiles bool

	Logger *slog.Logger
}

// NewProvider returns the configured provider.
//
// Vault wins when both are configured, so that a deployment which forgot to
// remove a development key file does not silently prefer it.
func NewProvider(ctx context.Context, cfg ProviderConfig) (Provider, error) {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}

	if cfg.VaultAddress == "" {
		if cfg.KeyFile == "" {
			return nil, errors.New("keys: no key source configured; " +
				"set -vault-addr for Vault, or -key-file for development")
		}
		log.Warn("using the development key file provider — " +
			"no authentication, no lease, no audit, and the material sits on an " +
			"ordinary filesystem")
		return NewFileProvider(cfg.KeyFile, cfg.AllowInsecureKeyFilePerms)
	}

	if cfg.KeyFile != "" {
		log.Warn("both a Vault address and a key file are configured; using Vault",
			"ignored_key_file", cfg.KeyFile)
	}

	// Both credentials are read from owner-only files when given as files;
	// inline values are refused unless allowed, and then warned about.
	secretID, warn, err := ResolveSecret(VaultSecretIDSource, cfg.SecretID, cfg.SecretIDFile, cfg.RequireSecretFiles)
	if err != nil {
		return nil, err
	}
	if warn != "" {
		log.Warn(warn)
	}
	token, warn, err := ResolveSecret(VaultTokenSource, cfg.Token, cfg.TokenFile, cfg.RequireSecretFiles)
	if err != nil {
		return nil, err
	}
	if warn != "" {
		log.Warn(warn)
	}

	p, err := NewVaultProvider(ctx, VaultConfig{
		Address:    cfg.VaultAddress,
		Mount:      cfg.VaultMount,
		Prefix:     cfg.VaultPrefix,
		Token:      token,
		RoleID:     cfg.RoleID,
		SecretID:   secretID,
		CACertFile: cfg.VaultCACertFile,

		AllowLoopbackHTTP: cfg.AllowLoopbackHTTP,
		Logger:            log,
	})
	if err != nil {
		return nil, err
	}

	log.Info("key provider: HashiCorp Vault",
		"address", cfg.VaultAddress,
		"auth", authMethod(token))
	return p, nil
}

func authMethod(token string) string {
	if token != "" {
		return "static token"
	}
	return "approle"
}
