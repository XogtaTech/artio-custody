// Package gcs implements the xogtatech cloudcopy Provider for
// Google Cloud Storage.
//
// Copyright (c) 2024 xogtatech.com — https://xogtatech.com
// Licensed under the Apache License, Version 2.0
package gcs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xogtatech/cloudcopy/internal/provider"
)

// GCSProvider implements provider.Provider for Google Cloud Storage.
type GCSProvider struct{}

func (p *GCSProvider) Name() provider.Name { return provider.GCS }

func (p *GCSProvider) VaultFields(auth provider.AuthMethod, prefix string) []string {
	switch auth {
	case provider.AuthGCSHMAC:
		return []string{
			prefix + "gcs_access_key_id",
			prefix + "gcs_secret_access_key",
		}
	case provider.AuthGCSServiceAccount:
		return []string{prefix + "gcs_service_account_json"}
	default:
		return nil
	}
}

func (p *GCSProvider) BuildCredentials(
	data map[string]any,
	auth provider.AuthMethod,
	prefix string,
) (*provider.Credentials, error) {
	creds := &provider.Credentials{
		Provider: provider.GCS,
		Auth:     auth,
	}
	var err error
	switch auth {
	case provider.AuthGCSHMAC:
		creds.GCSAccessKeyID, err = provider.RequireField(data, prefix+"gcs_access_key_id")
		if err != nil {
			return nil, err
		}
		creds.GCSSecretAccessKey, err = provider.RequireField(data, prefix+"gcs_secret_access_key")
		if err != nil {
			return nil, err
		}
	case provider.AuthGCSServiceAccount:
		creds.GCSServiceAccountJSON, err = provider.RequireField(data,
			prefix+"gcs_service_account_json")
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("gcs: unsupported auth method %q", auth)
	}
	return creds, nil
}

// BuildDestURL builds a GCS URL in rclone format: gcs:<bucket>/<path>
func (p *GCSProvider) BuildDestURL(
	creds *provider.Credentials,
	bucket, destPath string,
) (*provider.DestURL, error) {
	if bucket == "" {
		return nil, fmt.Errorf("gcs: --bucket is required")
	}
	clean := strings.Trim(destPath, "/")
	dest := "gcs:" + bucket
	if clean != "" {
		dest += "/" + clean
	}
	return &provider.DestURL{Full: dest, Safe: dest}, nil
}

func (p *GCSProvider) BuildManifestURL(
	creds *provider.Credentials,
	bucket, manifestKey string,
) (*provider.DestURL, error) {
	url := fmt.Sprintf("gcs:%s/_manifests/%s", bucket, manifestKey)
	return &provider.DestURL{Full: url, Safe: url}, nil
}

// Env injects GCS credentials for rclone.
// Service account JSON is written to a temp file and GOOGLE_APPLICATION_CREDENTIALS
// is set — the JSON itself is never passed as a CLI arg or env value.
func (p *GCSProvider) Env(creds *provider.Credentials) []string {
	switch creds.Auth {
	case provider.AuthGCSHMAC:
		return []string{
			"RCLONE_GCS_ACCESS_KEY_ID="     + string(creds.GCSAccessKeyID),
			"RCLONE_GCS_SECRET_ACCESS_KEY=" + string(creds.GCSSecretAccessKey),
		}
	case provider.AuthGCSServiceAccount:
		// Write SA JSON to a temp file scoped to this process
		// The file is created with 0600 permissions
		path, err := writeTempSAJSON(creds.GCSServiceAccountJSON)
		if err != nil {
			return nil
		}
		return []string{"GOOGLE_APPLICATION_CREDENTIALS=" + path}
	}
	return nil
}

func (p *GCSProvider) ValidateConfig(cfg provider.ProviderConfig) error {
	if cfg.Bucket == "" {
		return fmt.Errorf("gcs: --bucket is required (GCS bucket name)")
	}
	switch cfg.AuthMethod {
	case provider.AuthGCSHMAC, provider.AuthGCSServiceAccount:
		return nil
	default:
		return fmt.Errorf("gcs: --auth-method must be hmac or service_account")
	}
}

// writeTempSAJSON writes service account JSON to a temp file with 0600 perms.
// The file path is returned; the caller should os.Remove it after the process exits.
func writeTempSAJSON(jsonBytes []byte) (string, error) {
	dir := os.TempDir()
	f, err := os.CreateTemp(dir, "cloudcopy-gcs-sa-*.json")
	if err != nil {
		return "", fmt.Errorf("create sa json temp file: %w", err)
	}
	defer f.Close()
	if err := os.Chmod(f.Name(), 0o600); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	if _, err := f.Write(jsonBytes); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return filepath.Clean(f.Name()), nil
}

func init() {
	provider.Register(provider.GCS, func() provider.Provider {
		return &GCSProvider{}
	})
}
