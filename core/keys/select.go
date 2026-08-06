package keys

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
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
	Token string

	VaultCACertFile      string
	VaultInsecureSkipTLS bool

	// KeyFile selects the development file provider. Ignored when a Vault
	// address is set.
	KeyFile                   string
	AllowInsecureKeyFilePerms bool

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

	secretID := cfg.SecretID
	if cfg.SecretIDFile != "" {
		raw, err := os.ReadFile(cfg.SecretIDFile)
		if err != nil {
			return nil, fmt.Errorf("keys: reading AppRole secret_id: %w", err)
		}
		defer clear(raw)
		secretID = strings.TrimSpace(string(raw))
	} else if cfg.SecretID != "" {
		log.Warn("AppRole secret_id was supplied on the command line, where it is " +
			"visible in the process table; prefer -vault-secret-id-file")
	}

	p, err := NewVaultProvider(ctx, VaultConfig{
		Address:            cfg.VaultAddress,
		Mount:              cfg.VaultMount,
		Prefix:             cfg.VaultPrefix,
		Token:              cfg.Token,
		RoleID:             cfg.RoleID,
		SecretID:           secretID,
		CACertFile:         cfg.VaultCACertFile,
		InsecureSkipVerify: cfg.VaultInsecureSkipTLS,
	})
	if err != nil {
		return nil, err
	}

	if cfg.VaultInsecureSkipTLS {
		log.Warn("Vault TLS verification is disabled — an unverified connection " +
			"to the key custodian is a machine-in-the-middle away from being the " +
			"whole compromise")
	}
	log.Info("key provider: HashiCorp Vault",
		"address", cfg.VaultAddress,
		"auth", authMethod(cfg))
	return p, nil
}

func authMethod(cfg ProviderConfig) string {
	if cfg.Token != "" {
		return "static token"
	}
	return "approle"
}
