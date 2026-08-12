package vault_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xogtatech/cloudcopy/internal/config"
	"github.com/xogtatech/cloudcopy/internal/provider"
	"github.com/xogtatech/cloudcopy/internal/logging"
	"github.com/xogtatech/cloudcopy/internal/vault"
)

const (
	mockToken     = "hvs.mock_test_token"
	mockSAS       = "?sv=MOCK_SAS_TOKEN"
	mockTenant    = "mock-tenant-id"
	mockClientID  = "mock-client-id"
	mockSecret    = "mock-client-secret"
	secretPath    = "secret/data/adls/test"
)

// mockVault serves the minimum Vault HTTP API needed by the client.
type mockVault struct {
	approleFail bool
	secretFail  bool
	revokesCalled int
}

func (m *mockVault) handler() http.Handler {
	mux := http.NewServeMux()

	// AppRole login
	mux.HandleFunc("/v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		if m.approleFail {
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{"invalid role"}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   mockToken,
				"lease_duration": 3600,
			},
		})
	})

	// K8s login
	mux.HandleFunc("/v1/auth/kubernetes/login", func(w http.ResponseWriter, r *http.Request) {
		if m.approleFail {
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{"invalid jwt"}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{"client_token": mockToken, "lease_duration": 3600},
		})
	})

	// Token revoke
	mux.HandleFunc("/v1/auth/token/revoke-self", func(w http.ResponseWriter, r *http.Request) {
		m.revokesCalled++
		w.WriteHeader(204)
	})

	// KV v2 secret read
	mux.HandleFunc("/v1/"+secretPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != mockToken {
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
			return
		}
		if m.secretFail {
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"sas_token":       mockSAS,
					"sp_tenant_id":    mockTenant,
					"sp_client_id":    mockClientID,
					"sp_client_secret": mockSecret,
				},
			},
		})
	})

	return mux
}

func newTestClient(t *testing.T, srv *httptest.Server,
	authMethod config.VaultAuthMethod, azureAuth string,
) *vault.Client {
	t.Helper()
	cfg := &config.Config{
		VaultAddr:         srv.URL,
		VaultAuthMethod:   authMethod,
		VaultToken:        []byte(mockToken),
		VaultRoleID:       []byte("test-role"),
		VaultSecretID:     []byte("test-secret"),
		VaultApproleMount: "approle",
		VaultK8sMount:     "kubernetes",
		VaultSecretPath:      secretPath,
		VaultSecretKeyPrefix: "",
		AuthMethod:           provider.AuthMethod(azureAuth),
	}
	log, _ := logging.New("ERROR", "test", "")
	client, err := vault.NewClient(cfg, log)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

// ── Token auth ────────────────────────────────────────────────────────────────

func TestVaultClient_TokenAuth_FetchSAS(t *testing.T) {
	mv := &mockVault{}
	srv := httptest.NewServer(mv.handler())
	defer srv.Close()

	client := newTestClient(t, srv, config.VaultAuthToken, "sas")
	if err := client.Login(); err != nil {
		t.Fatalf("Login: %v", err)
	}
	creds, err := client.FetchCredentials()
	if err != nil {
		t.Fatalf("FetchCredentials: %v", err)
	}
	defer creds.Zero()

	sas, err := creds.SASTokenString()
	if err != nil {
		t.Fatalf("SASTokenString: %v", err)
	}
	if sas != mockSAS {
		t.Errorf("got SAS %q, want %q", sas, mockSAS)
	}
}

func TestVaultClient_TokenAuth_FetchSP(t *testing.T) {
	mv := &mockVault{}
	srv := httptest.NewServer(mv.handler())
	defer srv.Close()

	client := newTestClient(t, srv, config.VaultAuthToken, "service_principal")
	if err := client.Login(); err != nil { t.Fatalf("Login: %v", err) }

	creds, err := client.FetchCredentials()
	if err != nil { t.Fatalf("FetchCredentials: %v", err) }
	defer creds.Zero()

	secret, err := creds.SPClientSecretString()
	if err != nil { t.Fatalf("SPClientSecretString: %v", err) }
	if secret != mockSecret {
		t.Errorf("got secret %q, want %q", secret, mockSecret)
	}
}

// ── AppRole auth ──────────────────────────────────────────────────────────────

func TestVaultClient_AppRole_Login(t *testing.T) {
	mv := &mockVault{}
	srv := httptest.NewServer(mv.handler())
	defer srv.Close()

	client := newTestClient(t, srv, config.VaultAuthAppRole, "sas")
	if err := client.Login(); err != nil {
		t.Fatalf("AppRole login failed: %v", err)
	}
	creds, err := client.FetchCredentials()
	if err != nil { t.Fatalf("FetchCredentials: %v", err) }
	defer creds.Zero()

	sas, _ := creds.SASTokenString()
	if sas != mockSAS { t.Errorf("got %q, want %q", sas, mockSAS) }
}

func TestVaultClient_AppRole_LoginFailure(t *testing.T) {
	mv := &mockVault{approleFail: true}
	srv := httptest.NewServer(mv.handler())
	defer srv.Close()

	client := newTestClient(t, srv, config.VaultAuthAppRole, "sas")
	if err := client.Login(); err == nil {
		t.Fatal("expected login failure")
	}
}

// ── Secret read failures ──────────────────────────────────────────────────────

func TestVaultClient_SecretFail_PermissionDenied(t *testing.T) {
	mv := &mockVault{secretFail: true}
	srv := httptest.NewServer(mv.handler())
	defer srv.Close()

	client := newTestClient(t, srv, config.VaultAuthToken, "sas")
	if err := client.Login(); err != nil { t.Fatalf("Login: %v", err) }
	if _, err := client.FetchCredentials(); err == nil {
		t.Fatal("expected error on secret read")
	}
}

// ── Token revocation ──────────────────────────────────────────────────────────

func TestVaultClient_AppRole_RevokesOnClose(t *testing.T) {
	mv := &mockVault{}
	srv := httptest.NewServer(mv.handler())
	defer srv.Close()

	client := newTestClient(t, srv, config.VaultAuthAppRole, "sas")
	if err := client.Login(); err != nil { t.Fatalf("Login: %v", err) }
	client.RevokeToken()
	if mv.revokesCalled != 1 {
		t.Errorf("expected 1 revoke call, got %d", mv.revokesCalled)
	}
}

func TestVaultClient_Token_DoesNotRevoke(t *testing.T) {
	mv := &mockVault{}
	srv := httptest.NewServer(mv.handler())
	defer srv.Close()

	client := newTestClient(t, srv, config.VaultAuthToken, "sas")
	if err := client.Login(); err != nil { t.Fatalf("Login: %v", err) }
	client.RevokeToken()
	if mv.revokesCalled != 0 {
		t.Errorf("static token should not be revoked, got %d revoke calls", mv.revokesCalled)
	}
}

// ── Credentials zeroing ───────────────────────────────────────────────────────

func TestCredentials_ZeroAfterClose(t *testing.T) {
	creds := &vault.Credentials{
		Type:           vault.CredSAS,
		SASToken:       []byte("?sv=SUPERSECRET"),
	}
	creds.Zero()
	for _, b := range creds.SASToken {
		if b != 0 { t.Error("SASToken not zeroed") }
	}
}

func TestCredentials_ZeroIdempotent(t *testing.T) {
	creds := &vault.Credentials{Type: vault.CredSAS, SASToken: []byte("x")}
	creds.Zero()
	creds.Zero() // should not panic
}

func TestCredentials_WrongTypeError(t *testing.T) {
	creds := &vault.Credentials{Type: vault.CredSAS, SASToken: []byte("?sv=x")}
	if _, err := creds.SPClientSecretString(); err == nil {
		t.Error("expected error accessing SP field on SAS credential")
	}
}

func TestCredentials_AfterZero_Error(t *testing.T) {
	creds := &vault.Credentials{Type: vault.CredSAS, SASToken: []byte("?sv=x")}
	creds.Zero()
	if _, err := creds.SASTokenString(); err == nil {
		t.Error("expected error accessing zeroed credentials")
	}
}

func TestCredentials_String_NoLeakage(t *testing.T) {
	creds := &vault.Credentials{
		Type:          vault.CredSAS,
		SASToken:      []byte("?sv=SUPERSECRET"),
	}
	s := creds.String()
	if containsStr(s, "SUPERSECRET") {
		t.Errorf("String() leaked credential value: %s", s)
	}
}

func containsStr(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
