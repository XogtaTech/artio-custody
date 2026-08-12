// Package vault handles authentication to HashiCorp Vault and credential retrieval.
package vault

import "fmt"

// AzureCredType identifies which Azure credential type was retrieved.
type AzureCredType int

const (
	CredSAS AzureCredType = iota
	CredServicePrincipal
)

// Credentials holds Azure credentials resolved from Vault.
// All sensitive fields are []byte and must be zeroed by calling Zero().
//
// Usage:
//
//	creds, err := client.FetchCredentials()
//	if err != nil { ... }
//	defer creds.Zero()
type Credentials struct {
	Type AzureCredType

	// SAS auth
	SASToken []byte

	// Service Principal auth
	SPTenantID     []byte
	SPClientID     []byte
	SPClientSecret []byte

	zeroed bool
}

// Zero overwrites all credential byte slices with zeros.
// Safe to call multiple times. Always call via defer.
func (c *Credentials) Zero() {
	if c == nil || c.zeroed {
		return
	}
	zeroSlice(c.SASToken)
	zeroSlice(c.SPTenantID)
	zeroSlice(c.SPClientID)
	zeroSlice(c.SPClientSecret)
	c.zeroed = true
}

// SASTokenString returns the SAS token as a string for URL construction.
// The caller must not store the result — use it inline.
func (c *Credentials) SASTokenString() (string, error) {
	if c.zeroed {
		return "", fmt.Errorf("credentials have been zeroed")
	}
	if c.Type != CredSAS {
		return "", fmt.Errorf("SASToken not available for credential type %d", c.Type)
	}
	return string(c.SASToken), nil
}

// SPClientSecretString returns the SP client secret as a string.
// Zero the result immediately after use.
func (c *Credentials) SPClientSecretString() (string, error) {
	if c.zeroed {
		return "", fmt.Errorf("credentials have been zeroed")
	}
	if c.Type != CredServicePrincipal {
		return "", fmt.Errorf("SPClientSecret not available for credential type %d", c.Type)
	}
	return string(c.SPClientSecret), nil
}

func zeroSlice(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// String intentionally omits all credential values.
func (c *Credentials) String() string {
	switch c.Type {
	case CredSAS:
		return fmt.Sprintf("Credentials{type=SAS zeroed=%v}", c.zeroed)
	case CredServicePrincipal:
		return fmt.Sprintf("Credentials{type=SP clientID=%s zeroed=%v}",
			string(c.SPClientID), c.zeroed)
	default:
		return fmt.Sprintf("Credentials{type=unknown zeroed=%v}", c.zeroed)
	}
}
