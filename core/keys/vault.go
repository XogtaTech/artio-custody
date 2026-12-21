package keys

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/core/tlsconf"
)

// HashiCorp Vault as the key custodian, from section 11:
//
//	Vault's role is custody and provisioning, not computation. It stores
//	k_index and the DEK, authenticates the caller, releases key material under
//	a lease, and audits every fetch. It does not perform crypto on our behalf —
//	this platform is the dedicated crypto platform.
//
// # Why this speaks HTTP directly
//
// The official client would pull a large dependency tree into every process
// that holds a key, and core has no dependencies at all — which is the cheapest
// supply-chain control this codebase has. What is actually needed is two
// endpoints: an AppRole login and a KV v2 read. Both are a JSON POST and a JSON
// GET.
//
// # Key versions are Vault versions
//
// KV v2 versions each write of a secret, which is exactly the generation
// numbering rotation needs. k_index v1 and v2 are two versions of one KV path,
// so "fetch the current key" and "fetch the generation I am migrating from" are
// the same read with a different query parameter — and Vault's own audit log
// records which generation each service asked for.
//
// # What this does about the key on the heap
//
// docs/deviations.md §5 records that the key passes through net/http and
// encoding/json before Ring.Load can take ownership, and that those copies are
// not zeroable. This mitigates what it can: the response body is read into a
// buffer this package owns, the hex value is extracted as bytes rather than
// decoded into an immutable string, and the buffer is zeroed on every exit
// path. The TLS record buffers inside net/http remain outside our control.
type VaultProvider struct {
	addr   string
	mount  string
	prefix string
	client *http.Client

	// auth is nil when a static token was supplied.
	auth *approleAuth

	mu      sync.Mutex
	token   []byte
	expires time.Time
}

// approleAuth holds AppRole credentials.
//
// AppRole rather than a static token because section 11 wants Vault to
// authenticate the caller: a role bound to a service identity, with a policy
// that permits exactly one key path, is what makes the capability split
// something Vault enforces rather than something the code promises.
type approleAuth struct {
	roleID   string
	secretID string
}

// VaultConfig parameterises the provider.
type VaultConfig struct {
	// Address is the Vault API base, e.g. https://vault.internal:8200.
	Address string

	// Mount is the KV v2 mount point. Vault's default is "secret".
	Mount string

	// Prefix is the path under the mount holding this platform's keys, so
	// that k_index lands at <mount>/data/<prefix>/k_index.
	Prefix string

	// Token is a static Vault token. Development and break-glass only —
	// prefer AppRole, which binds to a service identity and can be revoked
	// without touching every other caller.
	Token string

	// RoleID and SecretID authenticate via AppRole.
	RoleID   string
	SecretID string

	// CACertFile is the CA that signed Vault's certificate (VAULT_CACERT,
	// -vault-ca-cert). Without it the system roots are used. The chain and
	// the host name are always verified: there is no option to skip either,
	// because an unverified connection to the key custodian is a
	// machine-in-the-middle away from being the whole compromise.
	CACertFile string

	// AllowLoopbackHTTP accepts an http Address to a loopback host, for
	// development, with a warning (-allow-loopback-http,
	// ARTIO_ALLOW_LOOPBACK_HTTP). Any other http address is refused: the
	// certificate check above means nothing on a link that may be plaintext.
	AllowLoopbackHTTP bool

	// Logger receives the plaintext-link warning; nil is slog.Default.
	Logger *slog.Logger

	Timeout time.Duration
}

// VaultSkipVerifyEnv is the variable Vault's own clients read as "do not
// verify the Vault's certificate".
const VaultSkipVerifyEnv = "VAULT_SKIP_VERIFY"

// ErrVaultSkipVerify is what VAULT_SKIP_VERIFY=true gets.
var ErrVaultSkipVerify = errors.New("keys: " + VaultSkipVerifyEnv + "=true is refused: Artio always verifies the " +
	"Vault's certificate and name. Set VAULT_CACERT (or -vault-ca-cert) to the CA that signed it " +
	"(a development Vault started with `vault server -dev-tls` prints the path of its CA), and unset " +
	"VAULT_SKIP_VERIFY")

// CheckVaultSkipVerifyEnv refuses VAULT_SKIP_VERIFY=true. Artio always
// verifies the Vault it fetches keys from, so a true value is refused rather
// than ignored: the operator learns that it has no effect and what to do
// instead. Unset, empty or false is fine; a value strconv.ParseBool does not
// accept is refused rather than guessed at. The services call it at startup,
// before any connection, and NewVaultProvider calls it again.
func CheckVaultSkipVerifyEnv() error {
	v := strings.TrimSpace(os.Getenv(VaultSkipVerifyEnv))
	if v == "" {
		return nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fmt.Errorf("keys: %s=%q is not a boolean (use true or false)", VaultSkipVerifyEnv, v)
	}
	if b {
		return ErrVaultSkipVerify
	}
	return nil
}

// NewVaultProvider connects to Vault.
func NewVaultProvider(ctx context.Context, cfg VaultConfig) (*VaultProvider, error) {
	if cfg.Address == "" {
		return nil, errors.New("keys: no Vault address configured")
	}
	if _, err := url.Parse(cfg.Address); err != nil {
		return nil, fmt.Errorf("keys: bad Vault address: %w", err)
	}
	plaintext, err := tlsconf.CheckLink("the Vault address (-vault-addr, VAULT_ADDR)", cfg.Address, cfg.AllowLoopbackHTTP)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	if plaintext {
		log := cfg.Logger
		if log == nil {
			log = slog.Default()
		}
		log.Warn(tlsconf.LinkWarning("the Vault address"), "address", cfg.Address)
	}
	if cfg.Mount == "" {
		cfg.Mount = "secret"
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "tokenization"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.Token == "" && (cfg.RoleID == "" || cfg.SecretID == "") {
		return nil, errors.New("keys: Vault needs either a token or an AppRole role_id and secret_id")
	}

	if err := CheckVaultSkipVerifyEnv(); err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{MinVersion: tlsconf.OutsideMinVersion()}
	if cfg.CACertFile != "" {
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("keys: reading Vault CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("keys: Vault CA %s contains no usable certificates", cfg.CACertFile)
		}
		tlsCfg.RootCAs = pool
	}
	// HTTPS_PROXY/NO_PROXY are honoured (a malformed value is refused); the
	// TLS above is end to end through the tunnel and verified against the
	// Vault's name, never the proxy's.
	tr, err := netproxy.Transport()
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	tr.TLSClientConfig = tlsCfg
	p := &VaultProvider{
		addr:   cfg.Address,
		mount:  cfg.Mount,
		prefix: cfg.Prefix,
		client: &http.Client{
			Timeout:   cfg.Timeout,
			Transport: tr,
			// A redirect is followed only to the same scheme, host and port: never
			// off TLS, and never to another host with the X-Vault-Token header.
			CheckRedirect: tlsconf.SameOriginRedirect,
		},
	}

	if cfg.Token != "" {
		p.token = []byte(cfg.Token)
		// A static token has no lease this code can see; treat it as
		// long-lived and let Vault reject it when it expires.
		p.expires = time.Now().Add(365 * 24 * time.Hour)
	} else {
		p.auth = &approleAuth{roleID: cfg.RoleID, secretID: cfg.SecretID}
		if err := p.login(ctx); err != nil {
			return nil, err
		}
	}
	return p, nil
}

var _ Provider = (*VaultProvider)(nil)

// login exchanges AppRole credentials for a token.
func (p *VaultProvider) login(ctx context.Context) error {
	body, err := json.Marshal(map[string]string{
		"role_id":   p.auth.roleID,
		"secret_id": p.auth.secretID,
	})
	if err != nil {
		return err
	}

	raw, err := p.do(ctx, "POST", "/v1/auth/approle/login", body, false)
	if err != nil {
		return fmt.Errorf("keys: AppRole login: %w", err)
	}
	defer clear(raw)

	var resp struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("keys: decoding AppRole login: %w", err)
	}
	if resp.Auth.ClientToken == "" {
		return errors.New("keys: AppRole login returned no token")
	}

	p.mu.Lock()
	clear(p.token)
	p.token = []byte(resp.Auth.ClientToken)
	lease := time.Duration(resp.Auth.LeaseDuration) * time.Second
	if lease <= 0 {
		lease = time.Hour
	}
	// Re-login well before expiry. A batch run that loses its token halfway
	// through fails in the middle of assignment, which is a worse place to
	// discover it than at the next fetch.
	p.expires = time.Now().Add(lease - lease/4)
	p.mu.Unlock()
	return nil
}

// Fetch returns the current version of a key.
func (p *VaultProvider) Fetch(ctx context.Context, purpose Purpose) (int, []byte, error) {
	return p.read(ctx, purpose, 0)
}

// FetchVersion returns one specific version.
//
// Rotation needs this: k1 and k2 are both live during the index recompute, and
// both DEK versions during an online re-encrypt.
func (p *VaultProvider) FetchVersion(ctx context.Context, purpose Purpose, version int) ([]byte, error) {
	if version < 1 {
		return nil, fmt.Errorf("keys: invalid version %d", version)
	}
	_, material, err := p.read(ctx, purpose, version)
	return material, err
}

// read performs the KV v2 read. version of zero means the current one.
func (p *VaultProvider) read(ctx context.Context, purpose Purpose, version int) (int, []byte, error) {
	switch purpose {
	case PurposeIndex, PurposeDEK:
	default:
		return 0, nil, fmt.Errorf("keys: unknown purpose %q", purpose)
	}

	path := fmt.Sprintf("/v1/%s/data/%s/%s", p.mount, p.prefix, purpose)
	if version > 0 {
		path += "?version=" + strconv.Itoa(version)
	}

	raw, err := p.do(ctx, "GET", path, nil, true)
	if err != nil {
		return 0, nil, fmt.Errorf("keys: reading %s from Vault: %w", purpose, err)
	}
	// The response body contains the key. Zero it on every path out.
	defer clear(raw)

	return parseKVResponse(raw, purpose)
}

// parseKVResponse extracts the version and material from a KV v2 read.
//
// The hex value is pulled out as raw bytes rather than unmarshalled into a
// string. A Go string is immutable, so a key that reaches one cannot be zeroed
// and lives until the collector happens to reclaim it; keeping it in a []byte
// this package owns means it can be.
func parseKVResponse(raw []byte, purpose Purpose) (int, []byte, error) {
	var envelope struct {
		Data struct {
			Data     map[string]json.RawMessage `json:"data"`
			Metadata struct {
				Version   int  `json:"version"`
				Destroyed bool `json:"destroyed"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return 0, nil, fmt.Errorf("decoding Vault response: %w", err)
	}
	if envelope.Data.Metadata.Destroyed {
		// Section 10.1 step C5 destroys k1 once rotation completes. Reading a
		// destroyed version should say so plainly rather than fail obscurely.
		return 0, nil, fmt.Errorf("%s version %d has been destroyed",
			purpose, envelope.Data.Metadata.Version)
	}

	field, ok := envelope.Data.Data["key"]
	if !ok {
		return 0, nil, fmt.Errorf("Vault secret for %s has no \"key\" field", purpose)
	}
	// field is a JSON string: strip the quotes and decode in place.
	hexBytes := bytes.Trim(field, `"`)
	defer clear(hexBytes)

	material := make([]byte, hex.DecodedLen(len(hexBytes)))
	n, err := hex.Decode(material, hexBytes)
	if err != nil {
		clear(material)
		return 0, nil, fmt.Errorf("%s material is not valid hex: %w", purpose, err)
	}
	material = material[:n]

	if len(material) != Size {
		clear(material)
		return 0, nil, fmt.Errorf("%s is %d bytes, want %d", purpose, n, Size)
	}
	return envelope.Data.Metadata.Version, material, nil
}

// do performs one Vault request, re-authenticating if the token has expired.
func (p *VaultProvider) do(ctx context.Context, method, path string, body []byte, authed bool) ([]byte, error) {
	if authed {
		if err := p.ensureToken(ctx); err != nil {
			return nil, err
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, p.addr+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if authed {
		p.mu.Lock()
		req.Header.Set("X-Vault-Token", string(p.token))
		p.mu.Unlock()
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return raw, nil
	case http.StatusForbidden:
		// This is what the capability split looks like when Vault enforces it:
		// a service whose policy does not grant the path is refused here rather
		// than trusted not to ask.
		clear(raw)
		return nil, fmt.Errorf("%w: Vault denied access to %s", ErrPurpose, path)
	case http.StatusNotFound:
		clear(raw)
		return nil, fmt.Errorf("Vault has no secret at %s", path)
	default:
		msg := string(raw)
		clear(raw)
		return nil, fmt.Errorf("Vault returned %d for %s: %s", resp.StatusCode, path, truncate(msg, 200))
	}
}

func (p *VaultProvider) ensureToken(ctx context.Context) error {
	p.mu.Lock()
	valid := len(p.token) > 0 && time.Now().Before(p.expires)
	p.mu.Unlock()
	if valid {
		return nil
	}
	if p.auth == nil {
		return errors.New("keys: Vault token has expired and no AppRole is configured")
	}
	return p.login(ctx)
}

// Close zeroizes the cached Vault token.
//
// The token is not key material, but it is what authorises fetching key
// material, and it should not outlive the process's need for it.
func (p *VaultProvider) Close() {
	p.mu.Lock()
	clear(p.token)
	p.token = nil
	p.mu.Unlock()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
