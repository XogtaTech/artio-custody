package vault

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/xogtatech/cloudcopy/internal/config"
	"github.com/xogtatech/cloudcopy/internal/logging"
)

const (
	connectTimeout = 10 * time.Second
	readTimeout    = 30 * time.Second
)

// Client authenticates to Vault and fetches credentials.
// The client token is stored internally and zeroed on Close.
type Client struct {
	cfg         *config.Config
	log         *logging.Logger
	http        *http.Client
	clientToken []byte
}

// NewClient creates a Vault client with TLS 1.2+ enforced.
func NewClient(cfg *config.Config, log *logging.Logger) (*Client, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		//nolint:gosec // InsecureSkipVerify is only set when explicitly requested for local dev
		InsecureSkipVerify: cfg.VaultSkipVerify,
	}
	if cfg.VaultSkipVerify {
		log.Warn("VaultSkipVerify=true — TLS certificate validation disabled. Dev only.")
	}

	transport := &http.Transport{TLSClientConfig: tlsCfg}
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   readTimeout,
	}
	return &Client{cfg: cfg, log: log, http: httpClient}, nil
}

// Login authenticates using the configured auth method and stores the token.
func (c *Client) Login() error {
	c.log.Info("Vault login — method=%s addr=%s", c.cfg.VaultAuthMethod, c.cfg.VaultAddr)
	var err error
	switch c.cfg.VaultAuthMethod {
	case config.VaultAuthToken:
		err = c.loginWithToken()
	case config.VaultAuthAppRole:
		err = c.loginWithAppRole()
	case config.VaultAuthKubernetes:
		err = c.loginWithKubernetes()
	default:
		err = fmt.Errorf("unknown vault auth method: %q", c.cfg.VaultAuthMethod)
	}
	if err != nil {
		return fmt.Errorf("vault login: %w", err)
	}
	c.log.Info("Vault login successful")
	return nil
}

// FetchCredentials reads the ADLS credentials from Vault KV v2.
func (c *Client) FetchCredentials() (*Credentials, error) {
	if len(c.clientToken) == 0 {
		return nil, fmt.Errorf("Login() must be called before FetchCredentials()")
	}
	c.log.Info("Reading Vault secret — path=%s", c.cfg.VaultSecretPath)

	data, err := c.readKVSecret(c.cfg.VaultSecretPath)
	if err != nil {
		return nil, err
	}
	return c.buildCredentials(data)
}

// FetchRawSecret returns the raw KV v2 data map for the configured secret path.
// Use this with a Provider's BuildCredentials() to assemble typed credentials
// without creating a circular import between vault and provider packages.
func (c *Client) FetchRawSecret() (map[string]any, error) {
	if len(c.clientToken) == 0 {
		return nil, fmt.Errorf("Login() must be called before FetchRawSecret()")
	}
	c.log.Info("Reading Vault secret — path=%s", c.cfg.VaultSecretPath)
	return c.readKVSecret(c.cfg.VaultSecretPath)
}

// RevokeToken revokes the client token. Always call via defer after Login.
// Static tokens (auth-method=token) are never revoked.
func (c *Client) RevokeToken() {
	if c.cfg.VaultAuthMethod == config.VaultAuthToken || len(c.clientToken) == 0 {
		return
	}
	c.log.Info("Revoking Vault token")
	_, _ = c.post("auth/token/revoke-self", nil)
	zeroSlice(c.clientToken)
	c.clientToken = nil
}

// ── Auth methods ──────────────────────────────────────────────────────────────

func (c *Client) loginWithToken() error {
	// Static token — store as-is; never self-revoke
	c.clientToken = make([]byte, len(c.cfg.VaultToken))
	copy(c.clientToken, c.cfg.VaultToken)
	// Zero the config copy immediately — we have our own copy
	zeroSlice(c.cfg.VaultToken)
	return nil
}

func (c *Client) loginWithAppRole() error {
	body := map[string]string{
		"role_id":   string(c.cfg.VaultRoleID),
		"secret_id": string(c.cfg.VaultSecretID),
	}
	// Zero config credentials immediately after building the request body
	defer func() {
		zeroSlice(c.cfg.VaultRoleID)
		zeroSlice(c.cfg.VaultSecretID)
	}()

	resp, err := c.post("auth/"+c.cfg.VaultApproleMount+"/login", body)
	if err != nil {
		return fmt.Errorf("approle login: %w", err)
	}

	token, err := extractStringPath(resp, "auth", "client_token")
	if err != nil {
		return fmt.Errorf("approle response missing client_token: %w", err)
	}
	c.clientToken = []byte(token)

	if lease, ok := resp["auth"].(map[string]any); ok {
		c.log.Info("AppRole login ok — lease=%vs", lease["lease_duration"])
	}
	return nil
}

func (c *Client) loginWithKubernetes() error {
	jwt, err := os.ReadFile(c.cfg.VaultK8sTokenPath)
	if err != nil {
		return fmt.Errorf("read k8s token %s: %w", c.cfg.VaultK8sTokenPath, err)
	}

	body := map[string]string{
		"jwt":  strings.TrimSpace(string(jwt)),
		"role": c.cfg.VaultK8sRole,
	}
	resp, err := c.post("auth/"+c.cfg.VaultK8sMount+"/login", body)
	if err != nil {
		return fmt.Errorf("kubernetes login: %w", err)
	}

	token, err := extractStringPath(resp, "auth", "client_token")
	if err != nil {
		return fmt.Errorf("kubernetes response missing client_token: %w", err)
	}
	c.clientToken = []byte(token)
	c.log.Info("Kubernetes login successful")
	return nil
}

// ── KV v2 ─────────────────────────────────────────────────────────────────────

func (c *Client) readKVSecret(path string) (map[string]any, error) {
	resp, err := c.get(path)
	if err != nil {
		return nil, fmt.Errorf("read secret %s: %w", path, err)
	}

	dataNode, ok := resp["data"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("vault response missing 'data' at path %s", path)
	}
	innerData, ok := dataNode["data"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("vault response missing 'data.data' — is %s a KV v2 path?", path)
	}
	return innerData, nil
}

func (c *Client) buildCredentials(data map[string]any) (*Credentials, error) {
	prefix := c.cfg.VaultSecretKeyPrefix
	creds := &Credentials{}

	switch c.cfg.AuthMethod {
	case "sas":
		sas, err := requireField(data, prefix+"sas_token")
		if err != nil {
			return nil, err
		}
		creds.Type = CredSAS
		creds.SASToken = []byte(sas)

	case "service_principal":
		tenant, err := requireField(data, prefix+"sp_tenant_id")
		if err != nil {
			return nil, err
		}
		clientID, err := requireField(data, prefix+"sp_client_id")
		if err != nil {
			return nil, err
		}
		secret, err := requireField(data, prefix+"sp_client_secret")
		if err != nil {
			return nil, err
		}
		creds.Type = CredServicePrincipal
		creds.SPTenantID     = []byte(tenant)
		creds.SPClientID     = []byte(clientID)
		creds.SPClientSecret = []byte(secret)

	default:
		return nil, fmt.Errorf("unknown auth method: %q", c.cfg.AuthMethod)
	}
	return creds, nil
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────

func (c *Client) get(path string) (map[string]any, error) {
	req, err := http.NewRequest(http.MethodGet, c.vaultURL(path), nil)
	if err != nil {
		return nil, err
	}
	c.addHeaders(req)
	return c.doRequest(req)
}

func (c *Client) post(path string, body any) (map[string]any, error) {
	var buf *bytes.Buffer
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request: %w", err)
		}
		buf = bytes.NewBuffer(b)
	} else {
		buf = bytes.NewBuffer([]byte("{}"))
	}

	req, err := http.NewRequest(http.MethodPost, c.vaultURL(path), buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.addHeaders(req)
	return c.doRequest(req)
}

func (c *Client) addHeaders(req *http.Request) {
	if len(c.clientToken) > 0 {
		req.Header.Set("X-Vault-Token", string(c.clientToken))
	}
	if c.cfg.VaultNamespace != "" {
		req.Header.Set("X-Vault-Namespace", c.cfg.VaultNamespace)
	}
}

func (c *Client) doRequest(req *http.Request) (map[string]any, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http %s %s: %w", req.Method, req.URL.Path, err)
	}
	defer resp.Body.Close()

	c.log.Debug("Vault response — %s %s status=%d", req.Method, req.URL.Path, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}

	if resp.StatusCode == http.StatusNoContent {
		return map[string]any{}, nil
	}

	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("decode response (status=%d): %w", resp.StatusCode, err)
	}

	if resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("vault permission denied (403) — check policy for path %s", req.URL.Path)
	}
	if resp.StatusCode >= 400 {
		errs, _ := result["errors"].([]any)
		return nil, fmt.Errorf("vault error (status=%d): %v", resp.StatusCode, errs)
	}
	return result, nil
}

func (c *Client) vaultURL(path string) string {
	base := strings.TrimSuffix(c.cfg.VaultAddr, "/")
	return base + "/v1/" + path
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func requireField(data map[string]any, field string) (string, error) {
	v, ok := data[field]
	if !ok || v == nil {
		return "", fmt.Errorf("vault secret missing required field %q", field)
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("vault field %q is not a non-empty string", field)
	}
	return s, nil
}

func extractStringPath(m map[string]any, keys ...string) (string, error) {
	var cur any = m
	for _, k := range keys {
		node, ok := cur.(map[string]any)
		if !ok {
			return "", fmt.Errorf("path %v: not an object", keys)
		}
		cur = node[k]
	}
	s, ok := cur.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("path %v: not a non-empty string", keys)
	}
	return s, nil
}
