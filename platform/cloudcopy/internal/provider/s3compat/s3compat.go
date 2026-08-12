// Package s3compat implements the xogtatech cloudcopy Provider for
// S3-compatible object storage: MinIO, Wasabi, Backblaze B2, Ceph, etc.
//
// Copyright (c) 2024 xogtatech.com — https://xogtatech.com
// Licensed under the Apache License, Version 2.0
package s3compat

import (
	"fmt"
	"strings"

	"github.com/xogtatech/cloudcopy/internal/provider"
)

// S3CompatProvider implements provider.Provider for S3-compatible stores.
type S3CompatProvider struct{}

func (p *S3CompatProvider) Name() provider.Name { return provider.S3Compat }

func (p *S3CompatProvider) VaultFields(auth provider.AuthMethod, prefix string) []string {
	return []string{
		prefix + "s3_access_key_id",
		prefix + "s3_secret_access_key",
		// Endpoint is optional in Vault — can also be set via --endpoint flag
		prefix + "s3_endpoint",
	}
}

func (p *S3CompatProvider) BuildCredentials(
	data map[string]any,
	auth provider.AuthMethod,
	prefix string,
) (*provider.Credentials, error) {
	creds := &provider.Credentials{
		Provider: provider.S3Compat,
		Auth:     auth,
	}
	var err error
	creds.AccessKeyID, err = provider.RequireField(data, prefix+"s3_access_key_id")
	if err != nil {
		return nil, err
	}
	creds.SecretAccessKey, err = provider.RequireField(data, prefix+"s3_secret_access_key")
	if err != nil {
		return nil, err
	}
	// Endpoint from Vault is optional — CLI --endpoint takes precedence
	endpointBytes := provider.OptionalField(data, prefix+"s3_endpoint")
	if len(endpointBytes) > 0 {
		creds.Endpoint = string(endpointBytes)
		// Zero immediately — stored as string, not []byte
		for i := range endpointBytes {
			endpointBytes[i] = 0
		}
	}
	return creds, nil
}

// BuildDestURL builds an rclone S3-compatible URL.
// rclone uses the provider name to distinguish S3-compat from native S3.
func (p *S3CompatProvider) BuildDestURL(
	creds *provider.Credentials,
	bucket, destPath string,
) (*provider.DestURL, error) {
	if bucket == "" {
		return nil, fmt.Errorf("s3compat: --bucket is required")
	}
	// rclone S3-compat remote: configured as "s3compat" in rclone config
	// We pass endpoint via env — rclone reads RCLONE_S3_ENDPOINT
	clean := strings.Trim(destPath, "/")
	dest := ":s3:" + bucket
	if clean != "" {
		dest += "/" + clean
	}
	return &provider.DestURL{Full: dest, Safe: dest}, nil
}

func (p *S3CompatProvider) BuildManifestURL(
	creds *provider.Credentials,
	bucket, manifestKey string,
) (*provider.DestURL, error) {
	url := fmt.Sprintf(":s3:%s/_manifests/%s", bucket, manifestKey)
	return &provider.DestURL{Full: url, Safe: url}, nil
}

// Env injects S3-compat credentials and endpoint for rclone.
func (p *S3CompatProvider) Env(creds *provider.Credentials) []string {
	env := []string{
		"AWS_ACCESS_KEY_ID="     + string(creds.AccessKeyID),
		"AWS_SECRET_ACCESS_KEY=" + string(creds.SecretAccessKey),
		// Tell rclone to use path-style addressing (required by MinIO and most S3-compat stores)
		"RCLONE_S3_FORCE_PATH_STYLE=true",
		// Disable AWS-specific checksum validation that breaks on some S3-compat stores
		"RCLONE_S3_DISABLE_CHECKSUM=false",
	}
	if creds.Endpoint != "" {
		env = append(env,
			"RCLONE_S3_ENDPOINT="+creds.Endpoint,
			// S3-compat stores typically don't need region but rclone requires a value
			"AWS_DEFAULT_REGION=us-east-1",
		)
	}
	return env
}

func (p *S3CompatProvider) ValidateConfig(cfg provider.ProviderConfig) error {
	if cfg.Bucket == "" {
		return fmt.Errorf("s3compat: --bucket is required")
	}
	if cfg.Endpoint == "" {
		return fmt.Errorf("s3compat: --endpoint is required " +
			"(e.g. https://minio.internal:9000)")
	}
	return nil
}

func init() {
	provider.Register(provider.S3Compat, func() provider.Provider {
		return &S3CompatProvider{}
	})
}
