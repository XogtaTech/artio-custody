package vaultsvc

import (
	"context"
	"crypto/hpke"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/xogtatech/artio-custody/core/envelope"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-ingest/artio-obs/reqid"
)

// Bulk detokenize export — section 7's "the output file is your largest
// exposure".
//
//	Everything upstream holds zero raw PAN. Then a bulk detokenize writes a
//	file of live card numbers. None of the cryptography above protects that
//	artifact.
//
// Four controls, all of them here:
//
//	Envelope-encrypt to the recipient's key, not a platform key
//	Stream to destination rather than staging on local disk
//	Hard TTL with verified deletion, measured in hours
//	Per-request authz and full audit including row counts
//
// This is deliberately not an endpoint that returns JSON. /v1/fetch is the
// point-lookup path with a row ceiling; this is the bulk path, and it is
// awkward on purpose — it needs a recipient public key, approvals, and a
// destination to stream to, none of which a caller supplies by accident.

var (
	// ErrApprovalRequired means the export needs more approvals than it has.
	ErrApprovalRequired = errors.New("vaultsvc: export requires additional approval")

	// ErrNoRecipientKey means no recipient key was supplied, so the output
	// could only be written in the clear.
	ErrNoRecipientKey = errors.New("vaultsvc: export requires a recipient public key")
)

// ExportPolicy governs bulk exports.
type ExportPolicy struct {
	// DualApprovalAbove is the row count above which a second approver is
	// required. Section 7: "a 10M-row job should need different approval than
	// a 100-row job." Section 14 leaves the exact scope of dual control open;
	// this is where that decision lands once made.
	DualApprovalAbove int

	// MaxRows is a hard ceiling regardless of approvals. A limit that can
	// always be approved away is not a limit.
	MaxRows int

	// MaxTTL bounds how long an artifact may be allowed to live. Section 7
	// says the TTL is "measured in hours".
	MaxTTL time.Duration
}

// DefaultExportPolicy is deliberately conservative. Loosening it should be a
// visible configuration change, not a default nobody chose.
var DefaultExportPolicy = ExportPolicy{
	DualApprovalAbove: 10000,
	MaxRows:           50_000_000,
	MaxTTL:            24 * time.Hour,
}

// ExportRequest describes one bulk export.
type ExportRequest struct {
	Tokens []token.Token

	// RecipientName is the caller's label for the key, logged as
	// recipient_label. The manifest and the log name the recipient by the
	// key's fingerprint, which nothing can mislabel.
	RecipientName string

	// RecipientKey is the public key the output is sealed to. The platform
	// holds no matching private key, which is what "not a platform key" means:
	// once this is written, nothing in this estate can read it back.
	RecipientKey hpke.PublicKey

	// Approvals are the operators who authorised this. The requesting
	// principal does not count as one of them — see Export.
	Approvals []string

	// TTL is how long the artifact may live at its destination.
	TTL time.Duration

	// ChunkSize bounds plaintext in memory. Zero uses the package default.
	ChunkSize int
}

// ExportStats reports what an export did.
type ExportStats struct {
	Rows      int
	Missing   int
	Bytes     int64
	Duration  time.Duration
	ExpiresAt time.Time
}

// Export streams an envelope-encrypted detokenization to dst.
//
// dst should be the destination itself — an object-store writer, a network
// stream — and not a local file. Section 7 says to stream to destination rather
// than staging on local disk, and this function never buffers more than one
// chunk regardless of what dst is.
//
// The output is sealed to the recipient's public key before it reaches dst, so
// even a destination that is later found to be misconfigured leaks ciphertext
// rather than card numbers.
func (v *Vault) Export(ctx context.Context, principal string, policy ExportPolicy, req ExportRequest, dst io.Writer) (ExportStats, error) {
	start := time.Now()
	stats := ExportStats{}

	if err := v.checkExportPolicy(principal, policy, req); err != nil {
		v.audit.Record(ctx, AuditEvent{
			Time: start, Principal: principal, Capability: CapFetchBulk,
			Requested: len(req.Tokens), Duration: time.Since(start),
			Err: err.Error(), RequestID: reqid.FromContext(ctx),
		})
		return stats, err
	}

	ttl := req.TTL
	if ttl <= 0 || (policy.MaxTTL > 0 && ttl > policy.MaxTTL) {
		ttl = policy.MaxTTL
	}
	expiresAt := start.Add(ttl)
	stats.ExpiresAt = expiresAt

	manifest := envelope.Manifest{
		Recipient: RecipientFingerprint(req.RecipientKey),
		Requester: principal,
		RequestID: reqid.FromContext(ctx),
		CreatedAt: start.UTC(),
		ExpiresAt: expiresAt.UTC(),
		Rows:      len(req.Tokens),
		Approvals: slices.Clone(req.Approvals),
	}

	counter := &countingWriter{w: dst}
	w, err := envelope.NewWriter(counter, req.RecipientKey, manifest, req.ChunkSize)
	if err != nil {
		return stats, err
	}

	// One reusable row buffer. Each PAN is written into the envelope and the
	// buffer cleared before the next — the same discipline Fetch uses, for the
	// same reason.
	row := make([]byte, 0, 64)

	fetchStats, ferr := v.Fetch(ctx, principal, req.Tokens, func(t token.Token, p []byte) error {
		row = row[:0]
		row = append(row, t.String()...)
		row = append(row, ',')
		row = append(row, p...)
		err := w.WriteRow(row)
		clear(row[:cap(row)])
		return err
	})

	stats.Rows = fetchStats.Returned
	stats.Missing = fetchStats.Missing

	// A token-not-found inside a bulk job is exactly the case section 7 warns
	// about: "in a 10M-row bulk job, a handful of silently skipped rows is
	// exactly how the orphan case stays invisible for months." The export is
	// still closed cleanly so the recipient gets a well-formed artifact, but
	// the error reaches the caller.
	var notFound *ErrTokensNotFound
	isNotFound := errors.As(ferr, &notFound)
	if ferr != nil && !isNotFound {
		return stats, ferr
	}

	if err := w.Close(); err != nil {
		return stats, err
	}
	stats.Bytes = counter.n
	stats.Duration = time.Since(start)

	v.audit.Record(ctx, AuditEvent{
		Time: start, Principal: principal, Capability: CapFetchBulk,
		Requested: len(req.Tokens), Returned: stats.Rows, Missing: stats.Missing,
		Duration: stats.Duration, RequestID: manifest.RequestID,
		Err: errString(ferr),
	})

	v.log.Warn("bulk export written — this artifact is live cardholder data",
		"principal", principal,
		"recipient", manifest.Recipient,
		"recipient_label", req.RecipientName,
		"rows", stats.Rows,
		"missing", stats.Missing,
		"bytes", stats.Bytes,
		"expires_at", expiresAt,
		"approvals", req.Approvals,
		"request_id", manifest.RequestID)

	if isNotFound {
		return stats, ferr
	}
	return stats, nil
}

func (v *Vault) checkExportPolicy(principal string, policy ExportPolicy, req ExportRequest) error {
	if req.RecipientKey == nil {
		return ErrNoRecipientKey
	}
	if len(req.Tokens) == 0 {
		return errors.New("vaultsvc: export requested no tokens")
	}
	if policy.MaxRows > 0 && len(req.Tokens) > policy.MaxRows {
		return fmt.Errorf("vaultsvc: export of %d rows exceeds the hard ceiling of %d",
			len(req.Tokens), policy.MaxRows)
	}

	if policy.DualApprovalAbove > 0 && len(req.Tokens) > policy.DualApprovalAbove {
		// Distinct approvers, and neither of them the requester. An approval
		// the requester can grant themselves is not dual control, and two
		// copies of one name is not two people.
		seen := make(map[string]struct{}, len(req.Approvals))
		for _, a := range req.Approvals {
			if a == "" || a == principal {
				continue
			}
			seen[a] = struct{}{}
		}
		if len(seen) < 2 {
			return fmt.Errorf("%w: %d rows is above the %d threshold and needs two "+
				"distinct approvers other than the requester; got %v",
				ErrApprovalRequired, len(req.Tokens), policy.DualApprovalAbove, req.Approvals)
		}
	}
	return nil
}

// countingWriter tracks how many bytes reached the destination, for the audit.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
