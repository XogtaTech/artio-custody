package gateway

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// Capability is one thing a caller may do through the gateway.
//
// Section 6 splits lookup from tokenize because the latency gap between them is
// an oracle. The capabilities are split for the same reason plus a stronger
// one: residual risk 4 is that anyone who can call tokenize builds PAN-to-token
// pairs for cards they hold, and that is "not addressable by cryptography".
// Authorization, rate limits and audit are the whole mitigation, so they have
// to be granular enough to hand out separately.
type Capability string

const (
	// CapLookup resolves PANs that are already known. Never creates.
	CapLookup Capability = "api:lookup"

	// CapTokenize may create. Rate-limited, padded, audited.
	CapTokenize Capability = "api:tokenize"

	// CapBatchTokenize is bulk ingestion: a source system loading a file or a
	// table, not an application asking about one card.
	//
	// It is separate from CapTokenize because the two differ in every way that
	// matters to the mitigations. The oracle in residual risk 3 is "is this
	// card already known to you", asked one card at a time and answered by
	// latency; the fixed floor on /tokenize is what denies it. A migration
	// submitting five hundred cards per call and measuring the whole batch
	// learns nothing per card, so the floor buys no safety there — it only
	// caps a load that is meant to run at volume, and the micro-batcher behind
	// /tokenize is built for interactive lookups rather than ingestion.
	//
	// So this capability is granted to source systems and to nothing else, and
	// it is audited and row-limited like the rest.
	CapBatchTokenize Capability = "api:batch-tokenize"

	// CapDetokenize returns plaintext PANs. Section 13: any application
	// receiving detokenized data is CDE by definition, and that cascades to
	// its logs, backups, memory and downstream systems. This should be a very
	// short list.
	CapDetokenize Capability = "api:detokenize" // #nosec G101 -- a capability name granted to principals, not a credential

	// CapAttributes returns last four and brand — no CHD. This is the
	// capability most consumers should hold instead of CapDetokenize.
	CapAttributes Capability = "api:attributes"

	// CapAttributesBIN additionally returns the BIN.
	CapAttributesBIN Capability = "api:attributes:bin"

	// CapReveal labels /v1/reveal/detokenize in the metrics. It is never held
	// by a static principal: that route authenticates a workload identity
	// token and authorises against the reveal policy's grants instead.
	CapReveal Capability = "api:reveal"
)

var (
	ErrUnauthenticated = errors.New("gateway: unauthenticated")
	ErrForbidden       = errors.New("gateway: forbidden")
	ErrRowLimit        = errors.New("gateway: request exceeds this principal's row ceiling")
)

// Principal is an authenticated caller.
type Principal struct {
	Name         string       `json:"name"`
	Capabilities []Capability `json:"capabilities"`

	// MaxRows caps rows per request. Section 13 requires an agreed row-count
	// ceiling as a precondition of detokenize access, tiered so an application
	// pulling 10 PANs a day and one pulling 10M are treated differently.
	MaxRows int `json:"max_rows"`

	// RatePerSecond and Burst bound how fast this caller may create tokens.
	// The dictionary-oracle risk scales with volume, not with any single
	// request.
	RatePerSecond float64 `json:"rate_per_second"`
	Burst         int     `json:"burst"`

	// CDEAttested records the attestation section 13 makes a precondition for
	// receiving detokenized data.
	CDEAttested bool `json:"cde_attested"`

	// ClientCN, when set, requires the caller's TLS certificate to carry this
	// common name. Bearer credentials are a bootstrap; mTLS is what a
	// segmentation test expects to find.
	ClientCN string `json:"client_cn"`
}

// Has reports whether the principal holds a capability.
func (p Principal) Has(c Capability) bool {
	for _, got := range p.Capabilities {
		if got == c {
			return true
		}
	}
	return false
}

// Authorize checks a capability and a row count together.
func (p Principal) Authorize(c Capability, rows int) error {
	if !p.Has(c) {
		return fmt.Errorf("%w: %s lacks %s", ErrForbidden, p.Name, c)
	}
	if p.MaxRows > 0 && rows > p.MaxRows {
		return fmt.Errorf("%w: %s requested %d rows, ceiling is %d",
			ErrRowLimit, p.Name, rows, p.MaxRows)
	}
	return nil
}

// Authenticator resolves a request to a principal.
type Authenticator interface {
	Authenticate(r *http.Request) (Principal, error)
}

// StaticAuthenticator resolves bearer credentials, optionally pinned to a
// client certificate.
type StaticAuthenticator struct {
	mu     sync.RWMutex
	byCred map[string]Principal
}

// NewStaticAuthenticator validates and builds the principal table.
//
// It refuses a principal that holds detokenize without CDE attestation, for the
// same reason vaultsvc does: section 13 makes it definitional that an
// application receiving detokenized data is CDE, so granting it to an unattested
// caller is a scope leak, and startup is the right time to catch that.
// knownCapabilities are the capabilities a principal may name; any other
// is a typo and refused at startup rather than silently granting nothing.
var knownCapabilities = map[Capability]bool{
	CapLookup: true, CapTokenize: true, CapBatchTokenize: true, CapDetokenize: true,
	CapAttributes: true, CapAttributesBIN: true, CapReveal: true,
}

func NewStaticAuthenticator(principals map[string]Principal) (*StaticAuthenticator, error) {
	byCred := make(map[string]Principal, len(principals))
	for cred, p := range principals {
		if cred == "" {
			return nil, errors.New("gateway: empty credential in the principal table")
		}
		if len(cred) < 16 {
			return nil, fmt.Errorf("gateway: credential for %s is too short to be a secret", p.Name)
		}
		if p.Name == "" {
			return nil, errors.New("gateway: principal with no name")
		}
		for _, c := range p.Capabilities {
			if !knownCapabilities[c] {
				return nil, fmt.Errorf("gateway: %s names an unknown capability %q", p.Name, c)
			}
		}
		if p.Has(CapDetokenize) && !p.CDEAttested {
			return nil, fmt.Errorf("gateway: %s holds detokenize without CDE attestation; "+
				"an application receiving detokenized data is CDE by definition (section 13)",
				p.Name)
		}
		if p.Has(CapTokenize) && p.RatePerSecond <= 0 {
			// Residual risk 4 is mitigated by authz, rate limits and audit and
			// by nothing else. An unlimited tokenize grant removes one of the
			// three.
			return nil, fmt.Errorf("gateway: %s holds tokenize with no rate limit; "+
				"the dictionary-oracle risk is not addressable by cryptography (residual risk 4)",
				p.Name)
		}
		if p.Has(CapDetokenize) && p.RatePerSecond <= 0 {
			// Residual risk 5: a compromised legitimate detokenize caller pulling
			// live PANs is where a breach realistically happens. The row ceiling
			// bounds one request; the rate bounds how many. An unlimited grant
			// leaves only the ceiling, so refuse it at startup rather than
			// discover the gap in a pentest.
			return nil, fmt.Errorf("gateway: %s holds detokenize with no rate limit; "+
				"a per-request row ceiling does not bound the rate of requests (residual risk 5)",
				p.Name)
		}
		byCred[cred] = p
	}
	return &StaticAuthenticator{byCred: byCred}, nil
}

// Authenticate resolves the Authorization header and, where pinned, the client
// certificate.
func (a *StaticAuthenticator) Authenticate(r *http.Request) (Principal, error) {
	cred, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || cred == "" {
		return Principal{}, ErrUnauthenticated
	}

	a.mu.RLock()
	defer a.mu.RUnlock()

	// Constant-time comparison across the whole table rather than a map
	// lookup, which would leak credential validity through timing. This
	// service is the single entry point to the CDE; it should not be the thing
	// that tells an attacker when they have guessed a prefix.
	var found Principal
	match := 0
	for known, p := range a.byCred {
		if subtle.ConstantTimeCompare([]byte(known), []byte(cred)) == 1 {
			found = p
			match = 1
		}
	}
	if match == 0 {
		return Principal{}, ErrUnauthenticated
	}

	// A pinned certificate must match. Presenting the right bearer token from
	// the wrong client is exactly the case mTLS exists to catch.
	if found.ClientCN != "" {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			return Principal{}, fmt.Errorf("%w: %s requires a client certificate",
				ErrUnauthenticated, found.Name)
		}
		if r.TLS.PeerCertificates[0].Subject.CommonName != found.ClientCN {
			return Principal{}, fmt.Errorf("%w: certificate CN does not match %s",
				ErrUnauthenticated, found.Name)
		}
	}
	return found, nil
}
