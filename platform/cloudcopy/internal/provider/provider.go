// Package provider defines the cloud storage provider abstraction for cloudcopy.
//
// Each provider encapsulates URL construction, credential injection, and
// Vault secret field names for a specific cloud storage backend.
//
// Copyright (c) 2024 xogtatech.com — https://xogtatech.com
// Licensed under the Apache License, Version 2.0
package provider

import "fmt"

// Name identifies a cloud storage provider.
type Name string

const (
	Azure    Name = "azure"
	AWS      Name = "aws"
	GCS      Name = "gcs"
	S3Compat Name = "s3compat"
)

// AuthMethod is the credential strategy stored in Vault.
type AuthMethod string

const (
	AuthAzureSAS              AuthMethod = "sas"
	AuthAzureServicePrincipal AuthMethod = "service_principal"
	AuthAWSAccessKey          AuthMethod = "access_key"
	AuthAWSRole               AuthMethod = "iam_role"
	AuthGCSHMAC               AuthMethod = "hmac"
	AuthGCSServiceAccount     AuthMethod = "service_account"
)

// Credentials holds resolved secret values from Vault.
// All byte slices must be zeroed by calling Zero().
type Credentials struct {
	Provider Name
	Auth     AuthMethod

	SASToken              []byte
	SPTenantID            []byte
	SPClientID            []byte
	SPClientSecret        []byte
	AccessKeyID           []byte
	SecretAccessKey       []byte
	SessionToken          []byte
	Endpoint              string
	GCSAccessKeyID        []byte
	GCSSecretAccessKey    []byte
	GCSServiceAccountJSON []byte

	zeroed bool
}

// Zero overwrites all secret byte slices. Always call via defer.
func (c *Credentials) Zero() {
	if c == nil || c.zeroed {
		return
	}
	for _, b := range [][]byte{
		c.SASToken,
		c.SPTenantID, c.SPClientID, c.SPClientSecret,
		c.AccessKeyID, c.SecretAccessKey, c.SessionToken,
		c.GCSAccessKeyID, c.GCSSecretAccessKey,
		c.GCSServiceAccountJSON,
	} {
		for i := range b {
			b[i] = 0
		}
	}
	c.zeroed = true
}

func (c *Credentials) IsZeroed() bool { return c.zeroed }

func (c *Credentials) String() string {
	return fmt.Sprintf("Credentials{provider=%s auth=%s zeroed=%v}",
		c.Provider, c.Auth, c.zeroed)
}

// DestURL is a resolved destination URL for the transfer backend.
type DestURL struct {
	Full string // includes embedded auth — never log
	Safe string // credentials redacted — safe to log
}

// CopyOptions carries provider-agnostic transfer parameters.
type CopyOptions struct {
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
	DryRun              bool
	LogLevel            string
}

// ProviderConfig carries provider-specific parameters from CLI.
type ProviderConfig struct {
	Bucket     string
	Region     string
	Endpoint   string
	AuthMethod AuthMethod
}

// Provider is the interface every cloud storage provider must implement.
type Provider interface {
	Name() Name
	VaultFields(auth AuthMethod, prefix string) []string
	BuildCredentials(data map[string]any, auth AuthMethod, prefix string) (*Credentials, error)
	BuildDestURL(creds *Credentials, bucket, destPath string) (*DestURL, error)
	BuildManifestURL(creds *Credentials, bucket, manifestKey string) (*DestURL, error)
	Env(creds *Credentials) []string
	ValidateConfig(cfg ProviderConfig) error
}

// registry holds all registered provider constructors.
var registry = map[Name]func() Provider{}

// Register is called by provider sub-packages to self-register.
func Register(name Name, factory func() Provider) {
	registry[name] = factory
}

// NewProvider returns the Provider for the given name.
func NewProvider(name Name) (Provider, error) {
	f, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf(
			"unknown provider %q — supported: azure, aws, gcs, s3compat", name)
	}
	return f(), nil
}

// RequireField extracts a required string field from Vault KV v2 data.
func RequireField(data map[string]any, field string) ([]byte, error) {
	v, ok := data[field]
	if !ok || v == nil {
		return nil, fmt.Errorf("vault secret missing required field %q", field)
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return nil, fmt.Errorf("vault field %q is not a non-empty string", field)
	}
	return []byte(s), nil
}

// OptionalField extracts an optional string field — returns nil if absent.
func OptionalField(data map[string]any, field string) []byte {
	v, ok := data[field]
	if !ok || v == nil {
		return nil
	}
	s, _ := v.(string)
	return []byte(s)
}
