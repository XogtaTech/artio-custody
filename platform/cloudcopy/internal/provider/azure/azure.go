// Package azure implements the xogtatech cloudcopy Provider for
// Azure Data Lake Storage Gen2.
//
// Copyright (c) 2024 xogtatech.com — https://xogtatech.com
// Licensed under the Apache License, Version 2.0
package azure

import (
	"fmt"
	"strings"

	"github.com/xogtatech/cloudcopy/internal/provider"
)

// AzureProvider implements provider.Provider for ADLS Gen2.
type AzureProvider struct{}

func (p *AzureProvider) Name() provider.Name { return provider.Azure }

// VaultFields returns the KV v2 field names for the given auth method.
func (p *AzureProvider) VaultFields(auth provider.AuthMethod, prefix string) []string {
	switch auth {
	case provider.AuthAzureSAS:
		return []string{prefix + "sas_token"}
	case provider.AuthAzureServicePrincipal:
		return []string{
			prefix + "sp_tenant_id",
			prefix + "sp_client_id",
			prefix + "sp_client_secret",
		}
	default:
		return nil
	}
}

// BuildCredentials extracts Azure credentials from Vault KV v2 data.
func (p *AzureProvider) BuildCredentials(
	data map[string]any,
	auth provider.AuthMethod,
	prefix string,
) (*provider.Credentials, error) {
	creds := &provider.Credentials{
		Provider: provider.Azure,
		Auth:     auth,
	}
	var err error
	switch auth {
	case provider.AuthAzureSAS:
		creds.SASToken, err = provider.RequireField(data, prefix+"sas_token")
		if err != nil {
			return nil, err
		}
	case provider.AuthAzureServicePrincipal:
		creds.SPTenantID, err = provider.RequireField(data, prefix+"sp_tenant_id")
		if err != nil {
			return nil, err
		}
		creds.SPClientID, err = provider.RequireField(data, prefix+"sp_client_id")
		if err != nil {
			return nil, err
		}
		creds.SPClientSecret, err = provider.RequireField(data, prefix+"sp_client_secret")
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("azure: unsupported auth method %q", auth)
	}
	return creds, nil
}

// BuildDestURL constructs the ADLS Gen2 HTTPS destination URL.
//
//	https://<account>.dfs.core.windows.net/<container>/<path>[?<sas>]
func (p *AzureProvider) BuildDestURL(
	creds *provider.Credentials,
	bucket, destPath string,
) (*provider.DestURL, error) {
	storageAccount, container, err := splitAzureBucket(bucket)
	if err != nil {
		return nil, err
	}
	base := fmt.Sprintf("https://%s.dfs.core.windows.net/%s",
		storageAccount, container)
	if clean := strings.Trim(destPath, "/"); clean != "" {
		base += "/" + clean
	}
	safe := base + " [credentials from Vault]"
	full := base
	if creds.Auth == provider.AuthAzureSAS {
		full += string(creds.SASToken)
	}
	return &provider.DestURL{Full: full, Safe: safe}, nil
}

// BuildManifestURL constructs the _manifests/ trigger URL.
func (p *AzureProvider) BuildManifestURL(
	creds *provider.Credentials,
	bucket, manifestKey string,
) (*provider.DestURL, error) {
	storageAccount, container, err := splitAzureBucket(bucket)
	if err != nil {
		return nil, err
	}
	base := fmt.Sprintf("https://%s.dfs.core.windows.net/%s/_manifests/%s",
		storageAccount, container, manifestKey)
	full := base
	if creds.Auth == provider.AuthAzureSAS {
		full += string(creds.SASToken)
	}
	return &provider.DestURL{Full: full, Safe: base + " [SAS redacted]"}, nil
}

// Env returns environment variables for azcopy Service Principal auth.
// SAS is embedded in the URL, not an env var.
func (p *AzureProvider) Env(creds *provider.Credentials) []string {
	if creds.Auth == provider.AuthAzureServicePrincipal {
		return []string{
			"AZCOPY_SPA_CLIENT_SECRET=" + string(creds.SPClientSecret),
		}
	}
	return nil
}

// ValidateConfig checks Azure-specific required fields.
func (p *AzureProvider) ValidateConfig(cfg provider.ProviderConfig) error {
	if cfg.Bucket == "" {
		return fmt.Errorf("azure: --bucket must be <storage-account>/<container>")
	}
	if _, _, err := splitAzureBucket(cfg.Bucket); err != nil {
		return err
	}
	switch cfg.AuthMethod {
	case provider.AuthAzureSAS, provider.AuthAzureServicePrincipal:
		return nil
	default:
		return fmt.Errorf("azure: --auth-method must be sas or service_principal")
	}
}

// splitAzureBucket splits "myaccount/mycontainer" → ("myaccount", "mycontainer").
func splitAzureBucket(bucket string) (account, container string, err error) {
	parts := strings.SplitN(bucket, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf(
			"azure: --bucket must be <storage-account>/<container>, got %q", bucket)
	}
	return parts[0], parts[1], nil
}

func init() {
	provider.Register(provider.Azure, func() provider.Provider {
		return &AzureProvider{}
	})
}
