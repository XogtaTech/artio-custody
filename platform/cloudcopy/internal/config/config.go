// Package config holds all runtime configuration for cloudcopy.
//
// Copyright (c) 2024 xogtatech.com — https://xogtatech.com
// Licensed under the Apache License, Version 2.0
package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/xogtatech/cloudcopy/internal/backend"
	"github.com/xogtatech/cloudcopy/internal/provider"
)

// VaultAuthMethod selects how cloudcopy authenticates to Vault.
type VaultAuthMethod string

const (
	VaultAuthToken      VaultAuthMethod = "token"
	VaultAuthAppRole    VaultAuthMethod = "approle"
	VaultAuthKubernetes VaultAuthMethod = "kubernetes"
)

// Config holds all runtime parameters. Sensitive fields are []byte.
type Config struct {
	Provider   provider.Name
	AuthMethod provider.AuthMethod
	Backend    backend.Name
	BackendBin string
	Bucket     string
	DestPath   string
	Region     string
	Endpoint   string
	Source     string

	VaultAddr         string
	VaultNamespace    string
	VaultSkipVerify   bool
	VaultAuthMethod   VaultAuthMethod
	VaultToken        []byte
	VaultRoleID       []byte
	VaultSecretID     []byte
	VaultApproleMount string
	VaultK8sRole      string
	VaultK8sMount     string
	VaultK8sTokenPath string
	VaultSecretPath   string
	VaultSecretKeyPrefix string

	Recursive           bool
	Overwrite           string
	BlockSizeMB         int
	Concurrency         string
	CapMbps             int
	BlobType            string
	Tier                string
	ContentType         string
	PutMD5              bool
	CheckMD5            string
	IncludePattern      string
	ExcludePattern      string
	IncludeAfter        string
	IncludeBefore       string
	PreservePermissions bool

	MaxRetries    int
	RetryDelaySec int64

	DryRun          bool
	VerifyAfter     bool
	UploadManifest  bool
	DeleteOnSuccess bool
	SendWebhook     bool
	WebhookURL      string
	LogLevel        string
	LogDir          string
	JobID           string
	BypassVault     bool
}

// DefaultConfig returns a Config with safe defaults.
func DefaultConfig() *Config {
	return &Config{
		Provider:          provider.Azure,
		AuthMethod:        provider.AuthAzureSAS,
		BackendBin:        "azcopy",
		DestPath:          "/",
		VaultAddr:         "http://127.0.0.1:8200",
		VaultAuthMethod:   VaultAuthAppRole,
		VaultApproleMount: "approle",
		VaultK8sMount:     "kubernetes",
		VaultK8sTokenPath: "/var/run/secrets/kubernetes.io/serviceaccount/token",
		Recursive:         true,
		Overwrite:         "ifSourceNewer",
		BlockSizeMB:       8,
		Concurrency:       "AUTO",
		BlobType:          "Detect",
		PutMD5:            true,
		CheckMD5:          "FailIfDifferent",
		MaxRetries:        5,
		RetryDelaySec:     10,
		VerifyAfter:       true,
		UploadManifest:    true,
		LogLevel:          "INFO",
		LogDir:            "/var/log/cloudcopy",
	}
}

// Validate collects all errors before any network calls.
func (c *Config) Validate() error {
	var errs []string

	if c.Provider == "" {
		errs = append(errs, "--provider is required (azure, aws, gcs, s3compat)")
	}
	if strings.TrimSpace(c.Bucket) == "" {
		errs = append(errs, "--bucket is required")
	}
	if strings.TrimSpace(c.Source) == "" {
		errs = append(errs, "--source is required")
	}
	if strings.TrimSpace(c.VaultSecretPath) == "" && !c.BypassVault {
		errs = append(errs, "--vault-secret-path is required")
	}
	if !c.BypassVault {
		if err := c.validateVaultAuth(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if c.BlockSizeMB < 1 || c.BlockSizeMB > 100 {
		errs = append(errs, "--block-size-mb must be between 1 and 100")
	}
	if c.MaxRetries < 0 {
		errs = append(errs, "--max-retries must be >= 0")
	}
	if c.CapMbps < 0 {
		errs = append(errs, "--cap-mbps must be >= 0")
	}
	if c.SendWebhook && strings.TrimSpace(c.WebhookURL) == "" {
		errs = append(errs, "--webhook-url required when --send-webhook=true")
	}
	if c.Provider == provider.S3Compat && c.Endpoint == "" && !c.BypassVault {
		errs = append(errs, "--endpoint required for s3compat provider")
	}

	if len(errs) > 0 {
		return fmt.Errorf("validation failed:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return nil
}

func (c *Config) validateVaultAuth() error {
	var errs []string
	switch c.VaultAuthMethod {
	case VaultAuthToken:
		if len(c.VaultToken) == 0 {
			errs = append(errs, "--vault-token required for vault-auth-method=token")
		}
	case VaultAuthAppRole:
		if len(c.VaultRoleID) == 0 {
			errs = append(errs, "--vault-role-id required for vault-auth-method=approle")
		}
		if len(c.VaultSecretID) == 0 {
			errs = append(errs, "--vault-secret-id required for vault-auth-method=approle")
		}
	case VaultAuthKubernetes:
		if strings.TrimSpace(c.VaultK8sRole) == "" {
			errs = append(errs, "--vault-k8s-role required for vault-auth-method=kubernetes")
		}
	default:
		errs = append(errs, fmt.Sprintf("unknown vault-auth-method: %q", c.VaultAuthMethod))
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ResolveBackend sets the backend to the provider default if not set.
func (c *Config) ResolveBackend() {
	if c.Backend == "" {
		c.Backend = backend.DefaultBackend(c.Provider)
	}
	if c.BackendBin == "" {
		switch c.Backend {
		case backend.AzCopy:
			c.BackendBin = "azcopy"
		case backend.RClone:
			c.BackendBin = "rclone"
		}
	}
}

// CopyOptions converts config to the provider-agnostic CopyOptions.
func (c *Config) CopyOptions() *provider.CopyOptions {
	return &provider.CopyOptions{
		Recursive:           c.Recursive,
		Overwrite:           c.Overwrite,
		BlockSizeMB:         c.BlockSizeMB,
		Concurrency:         c.Concurrency,
		CapMbps:             c.CapMbps,
		BlobType:            c.BlobType,
		Tier:                c.Tier,
		ContentType:         c.ContentType,
		PutMD5:              c.PutMD5,
		CheckMD5:            c.CheckMD5,
		IncludePattern:      c.IncludePattern,
		ExcludePattern:      c.ExcludePattern,
		IncludeAfter:        c.IncludeAfter,
		IncludeBefore:       c.IncludeBefore,
		PreservePermissions: c.PreservePermissions,
		DryRun:              c.DryRun,
		LogLevel:            c.LogLevel,
	}
}

// ZeroCredentials overwrites all secret byte slices.
func (c *Config) ZeroCredentials() {
	for _, b := range [][]byte{c.VaultToken, c.VaultRoleID, c.VaultSecretID} {
		for i := range b {
			b[i] = 0
		}
	}
}

// NormalisedDestPath trims leading/trailing slashes.
func (c *Config) NormalisedDestPath() string {
	return strings.Trim(c.DestPath, "/")
}
