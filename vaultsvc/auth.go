package vaultsvc

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// Capability is one thing a caller may do.
//
// Section 4 requires store and fetch to sit under separate authorization. The
// tokenize service needs store, holds every mapping in the platform, and must
// never have fetch — otherwise a single compromise of the high-volume service
// yields the mappings and vault decryption together, which collapses the
// two-independent-compromises property the whole design rests on.
type Capability string

const (
	// CapStore permits writing a sealed PAN. Granted to the tokenize service.
	CapStore Capability = "vault:store"

	// CapFetch permits decrypting. Section 13: any application receiving
	// detokenized data is itself CDE, and that cascades to its logs, backups,
	// memory and downstream systems. This should be a short list.
	CapFetch Capability = "vault:fetch"

	// CapFetchBulk permits a request above a principal's ordinary row ceiling.
	// Section 7: a 10M-row job should need different approval from a 100-row
	// job, and section 14 leaves dual control for it as an open policy call.
	CapFetchBulk Capability = "vault:fetch:bulk"

	// CapAttributes permits last four and brand — non-CHD, and the lever that
	// keeps most consumers out of scope entirely.
	CapAttributes Capability = "vault:attributes"

	// CapAttributesBIN additionally permits the BIN. Separate because last
	// four alone is uncontroversial while BIN plus last four carries
	// truncation and reconstitution nuance in PCI DSS v4.0 — the design
	// requires that combination to be signed off, and this is where the
	// sign-off is recorded.
	CapAttributesBIN Capability = "vault:attributes:bin"

	// CapRotate permits the online DEK re-encrypt in section 10.
	CapRotate Capability = "vault:rotate"

	// CapRevealState permits reading and charging the reveal grant counters
	// (POST /v1/reveal/state/*). Granted to the gateway, which applies the
	// reveal policy but holds no database connection of its own. It reveals
	// nothing: the counters hold grant ids, counts and hashed run keys.
	CapRevealState Capability = "vault:reveal-state"
)

var (
	// ErrUnauthenticated means no usable credential was presented.
	ErrUnauthenticated = errors.New("vaultsvc: unauthenticated")

	// ErrForbidden means the principal lacks the capability.
	ErrForbidden = errors.New("vaultsvc: forbidden")

	// ErrRowLimit means the request exceeds what this principal may pull in
	// one call.
	ErrRowLimit = errors.New("vaultsvc: request exceeds this principal's row ceiling")
)

// Principal is an authenticated caller.
type Principal struct {
	// Name identifies the caller in the audit trail.
	Name string

	// Capabilities is the exact set granted. Absence is denial.
	Capabilities []Capability

	// MaxRows caps an ordinary request. Section 13 requires an agreed
	// row-count ceiling as a precondition of detokenize access, tiered so that
	// an application pulling 10 PANs a day for chargebacks and one pulling 10M
	// rows into a file are treated as the different problems they are.
	MaxRows int

	// MaxRowsBulk applies when the caller also holds CapFetchBulk: to a fetch,
	// when it is the larger ceiling, and to a sealed export whenever it is
	// set.
	MaxRowsBulk int

	// CDEAttested records that the caller has attested to being in the
	// cardholder data environment. Section 13 makes this definitional rather
	// than an assumption: receiving a PAN means storing, processing or
	// transmitting CHD. A principal with CapFetch and no attestation is a
	// configuration error, and NewStaticAuthorizer refuses it.
	CDEAttested bool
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
//
// Both in one call because they are one decision: the capability says whether
// this caller may decrypt at all, and the ceiling says how much. Checking them
// separately is how a bulk job slips through on a point-lookup grant.
func (p Principal) Authorize(c Capability, rows int) error {
	if !p.Has(c) {
		return fmt.Errorf("%w: %s lacks %s", ErrForbidden, p.Name, c)
	}

	limit := p.MaxRows
	if c == CapFetch && p.Has(CapFetchBulk) && p.MaxRowsBulk > limit {
		limit = p.MaxRowsBulk
	}
	// The export is the bulk path itself: its ceiling is MaxRowsBulk when the
	// principal has one, so a principal can hold a small ceiling for point
	// fetches and a large one for sealed exports (Custody's gateway does,
	// for /v1/reveal/export). Without MaxRowsBulk, MaxRows applies as before.
	if c == CapFetchBulk && p.MaxRowsBulk > 0 {
		limit = p.MaxRowsBulk
	}
	if limit > 0 && rows > limit {
		return fmt.Errorf("%w: %s requested %d rows, ceiling is %d",
			ErrRowLimit, p.Name, rows, limit)
	}
	return nil
}

// Authorizer resolves a request to a principal.
//
// An interface because the deployed system authenticates with mTLS at the
// gateway — section 13 puts every oracle control in one enforceable place —
// while this service still needs to make its own capability decision. Nothing
// here should assume the gateway got it right.
type Authorizer interface {
	Authenticate(r *http.Request) (Principal, error)
}

// StaticAuthorizer resolves bearer tokens from a fixed table.
//
// Adequate for development and for a first deployment behind mTLS at the
// gateway. It is not a substitute for real credential management: the tokens do
// not expire and there is no revocation beyond restarting the service.
type StaticAuthorizer struct {
	mu     sync.RWMutex
	byCred map[string]Principal
}

// knownCapabilities are the capabilities a principal may name; any other
// is a typo and refused at startup rather than silently granting nothing.
var knownCapabilities = map[Capability]bool{
	CapStore: true, CapFetch: true, CapFetchBulk: true, CapAttributes: true,
	CapAttributesBIN: true, CapRotate: true, CapRevealState: true,
}

// NewStaticAuthorizer builds an authorizer from credential to principal.
//
// It refuses a principal that holds CapFetch without CDE attestation. Section
// 13 is not ambiguous about this — an application receiving detokenized data is
// CDE by definition — so a configuration that grants fetch to an unattested
// caller is a scope leak, and the right time to catch it is startup.
func NewStaticAuthorizer(principals map[string]Principal) (*StaticAuthorizer, error) {
	byCred := make(map[string]Principal, len(principals))
	for cred, p := range principals {
		if cred == "" {
			return nil, errors.New("vaultsvc: empty credential in the principal table")
		}
		if p.Name == "" {
			return nil, errors.New("vaultsvc: principal with no name")
		}
		for _, c := range p.Capabilities {
			if !knownCapabilities[c] {
				return nil, fmt.Errorf("vaultsvc: %s names an unknown capability %q", p.Name, c)
			}
		}
		if (p.Has(CapFetch) || p.Has(CapFetchBulk)) && !p.CDEAttested {
			return nil, fmt.Errorf("vaultsvc: %s holds fetch without CDE attestation; "+
				"an application receiving detokenized data is CDE by definition (section 13)",
				p.Name)
		}
		// The combination the design exists to prevent.
		if p.Has(CapStore) && p.Has(CapFetch) {
			return nil, fmt.Errorf("vaultsvc: %s holds both store and fetch; "+
				"section 4 requires them under separate authorization", p.Name)
		}
		byCred[cred] = p
	}
	return &StaticAuthorizer{byCred: byCred}, nil
}

// Authenticate resolves the Authorization header.
func (a *StaticAuthorizer) Authenticate(r *http.Request) (Principal, error) {
	header := r.Header.Get("Authorization")
	cred, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || cred == "" {
		return Principal{}, ErrUnauthenticated
	}

	a.mu.RLock()
	defer a.mu.RUnlock()

	// Constant-time comparison across the whole table. A map lookup would leak
	// credential validity through timing, and this service is the one holding
	// the DEK.
	var found Principal
	var match int
	for known, p := range a.byCred {
		if subtle.ConstantTimeCompare([]byte(known), []byte(cred)) == 1 {
			found = p
			match = 1
		}
	}
	if match == 0 {
		return Principal{}, ErrUnauthenticated
	}
	return found, nil
}
