package vaultsvc

import (
	"context"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Authenticated export approvals: POST /v1/export/approvals.
//
// Above the dual-approval threshold a sealed export needs two approvers other
// than the requester. A list of names in the export request is not that: any
// caller can type two names. An approval here is a record an approver makes
// with their own credential, holding CapExportApprove, for one export: the
// requester, the recipient key, the exact token list (by digest) and its row
// count, with an expiry. The export then names the records by id; vaultsvc
// checks that each was made for this requester, key and token list, has not
// expired and has not been used, and uses them up in the same statement. The
// approvers on the manifest are the authenticated principals who made them.
//
// The one other way to carry approvals is CapExportGrantApprovals, held by
// Custody's gateway alone: it sends the approved_by of the reveal grant that
// authorised the export, read from the reviewed grant file, which is that
// path's approval record. A principal without it that sends names is refused.

// MaxApprovalTTL is the longest an approval may wait to be used.
const MaxApprovalTTL = 24 * time.Hour

// ErrApprovalInvalid is an approval id that is unknown, expired, used, or
// made for another export.
var ErrApprovalInvalid = errors.New("vaultsvc: an approval is unknown, expired, already used or for another export")

// ExportDigest is the digest an approval names a token list by: the SHA-256,
// in hex, of the tokens as the export sends them, lower case, each followed
// by a newline.
func ExportDigest(tokens []string) string {
	h := sha256.New()
	for _, t := range tokens {
		h.Write([]byte(strings.ToLower(t)))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// RecipientFingerprint names a recipient key: "sha256:" and the hex SHA-256 of
// its bytes. The manifest and the logs name the recipient by it.
func RecipientFingerprint(pub hpke.PublicKey) string {
	sum := sha256.Sum256(pub.Bytes())
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Approval is one approver's approval of one export.
type Approval struct {
	Approver     string
	Requester    string
	RecipientFP  string
	TokensSHA256 string
	Rows         int
	Expires      time.Time
}

// ExportApprovals keeps approval records.
type ExportApprovals interface {
	// Create records an approval and returns its id.
	Create(ctx context.Context, a Approval, now time.Time) (string, error)
	// Use checks every id against the export and uses them up, all or
	// none, returning their approvers. Any id that does not match, or two
	// ids by one approver, is ErrApprovalInvalid, and none is used.
	Use(ctx context.Context, ids []string, export Approval, now time.Time) ([]string, error)
}

// ApprovalStore keeps approvals in vaultsvc's database.
type ApprovalStore struct{ pool *pgxpool.Pool }

// NewApprovalStore returns an ApprovalStore over pool.
func NewApprovalStore(pool *pgxpool.Pool) (*ApprovalStore, error) {
	if pool == nil {
		return nil, errors.New("vaultsvc: no database pool for approvals")
	}
	return &ApprovalStore{pool: pool}, nil
}

// Ping confirms the table (core/pg's ExportApprovalSchema) exists.
func (s *ApprovalStore) Ping(ctx context.Context) error {
	var ok bool
	if err := s.pool.QueryRow(ctx, "SELECT to_regclass('export_approval') IS NOT NULL").Scan(&ok); err != nil {
		return fmt.Errorf("vaultsvc: approvals: %w", err)
	}
	if !ok {
		return errors.New("vaultsvc: table export_approval is missing; apply the schema")
	}
	return nil
}

// Create implements ExportApprovals.
func (s *ApprovalStore) Create(ctx context.Context, a Approval, now time.Time) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	_, err := s.pool.Exec(ctx, `
		INSERT INTO export_approval (id, approver, requester, recipient_fp, tokens_sha256, row_count, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		id, a.Approver, a.Requester, a.RecipientFP, a.TokensSHA256, a.Rows, now, a.Expires)
	if err != nil {
		return "", fmt.Errorf("vaultsvc: recording an approval: %w", err)
	}
	// Expired approvals are of no use to anyone; clear them as we go.
	_, _ = s.pool.Exec(ctx, "DELETE FROM export_approval WHERE expires_at < $1", now.Add(-MaxApprovalTTL))
	return id, nil
}

// Use implements ExportApprovals: one statement marks every matching, unused,
// unexpired id used, and the transaction keeps it only if all of them were.
func (s *ApprovalStore) Use(ctx context.Context, ids []string, e Approval, now time.Time) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("vaultsvc: approvals: %w", err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // a no-op after Commit
	rows, err := tx.Query(ctx, `
		UPDATE export_approval SET used_at = $2
		WHERE id = ANY($1) AND used_at IS NULL AND expires_at > $2
		  AND requester = $3 AND recipient_fp = $4 AND tokens_sha256 = $5 AND row_count = $6
		RETURNING approver`, ids, now, e.Requester, e.RecipientFP, e.TokensSHA256, e.Rows)
	if err != nil {
		return nil, fmt.Errorf("vaultsvc: approvals: %w", err)
	}
	var approvers []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			rows.Close()
			return nil, err
		}
		approvers = append(approvers, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vaultsvc: approvals: %w", err)
	}
	// Every id matched, and each is a different approver: two approvals by
	// one person are one approval, and none is used up.
	if len(approvers) != len(distinct(ids)) || len(distinct(approvers)) != len(approvers) {
		return nil, ErrApprovalInvalid
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("vaultsvc: approvals: %w", err)
	}
	return approvers, nil
}

func distinct(xs []string) map[string]struct{} {
	m := make(map[string]struct{}, len(xs))
	for _, x := range xs {
		m[x] = struct{}{}
	}
	return m
}

// SetExportApprovals serves POST /v1/export/approvals and approval_ids on
// POST /v1/export from s. Without it both are refused, and an export above
// the threshold can be approved only through the gateway's grant.
func (h *Handler) SetExportApprovals(s ExportApprovals) { h.approvals = s }

type approveRequestJSON struct {
	Requester    string `json:"requester"`
	RecipientKey string `json:"recipient_key"`
	TokensSHA256 string `json:"tokens_sha256"`
	Rows         int    `json:"rows"`
	TTLSeconds   int    `json:"ttl_seconds"`
}

func (h *Handler) handleExportApprove(w http.ResponseWriter, r *http.Request) {
	principal, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if err := principal.Authorize(CapExportApprove, 0); err != nil {
		h.fail(w, r, principal, err)
		return
	}
	if h.approvals == nil {
		h.respond(w, http.StatusServiceUnavailable, map[string]any{"error": "export approvals are not configured"})
		return
	}
	var req approveRequestJSON
	if !h.decode(w, r, &req) {
		return
	}
	pub, err := parseRecipientHex(req.RecipientKey)
	digest, derr := hex.DecodeString(req.TokensSHA256)
	ttl := time.Duration(req.TTLSeconds) * time.Second
	switch {
	case err != nil:
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "invalid recipient key"})
		return
	case derr != nil || len(digest) != sha256.Size || req.Rows <= 0 || req.Requester == "" || len(req.Requester) > 256:
		h.respond(w, http.StatusBadRequest, map[string]any{
			"error": "an approval names the requester, the rows and tokens_sha256 (hex SHA-256 of the token list)"})
		return
	case ttl <= 0 || ttl > MaxApprovalTTL:
		h.respond(w, http.StatusBadRequest, map[string]any{
			"error": fmt.Sprintf("ttl_seconds is required and at most %d", int(MaxApprovalTTL.Seconds()))})
		return
	case req.Requester == principal.Name:
		// An approval the requester gives itself is not one.
		h.respond(w, http.StatusForbidden, map[string]any{"error": "an approver cannot approve its own export"})
		return
	}
	now := time.Now().UTC()
	a := Approval{
		Approver: principal.Name, Requester: req.Requester, RecipientFP: RecipientFingerprint(pub),
		TokensSHA256: strings.ToLower(req.TokensSHA256), Rows: req.Rows, Expires: now.Add(ttl),
	}
	id, err := h.approvals.Create(r.Context(), a, now)
	if err != nil {
		h.log.Error("export approval not recorded", "error", err)
		h.respond(w, http.StatusServiceUnavailable, map[string]any{"error": "export approvals unavailable"})
		return
	}
	h.log.Info("export approved", "approver", principal.Name, "requester", req.Requester,
		"recipient", a.RecipientFP, "rows", req.Rows, "expires_at", a.Expires)
	h.respond(w, http.StatusOK, map[string]any{
		"approval_id": id, "approver": principal.Name, "recipient": a.RecipientFP,
		"expires_at": a.Expires.Format(time.RFC3339),
	})
}

// exportApprovals resolves an export request's approvals to authenticated
// approver names, or answers and returns false.
func (h *Handler) exportApprovals(w http.ResponseWriter, r *http.Request, principal Principal,
	req exportRequestJSON, pub hpke.PublicKey) ([]string, bool) {
	switch {
	case len(req.Approvals) > 0 && len(req.ApprovalIDs) > 0:
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "send approval_ids or approvals, not both"})
		return nil, false
	case len(req.Approvals) > 0:
		if !principal.Has(CapExportGrantApprovals) {
			h.log.Warn("export denied: approvals by name", "principal", principal.Name)
			h.respond(w, http.StatusForbidden, map[string]any{"error": "export approvals by name are not accepted; " +
				"approvers record approvals with POST /v1/export/approvals and the export names them in approval_ids"})
			return nil, false
		}
		return req.Approvals, true
	case len(req.ApprovalIDs) > 0:
		if h.approvals == nil {
			h.respond(w, http.StatusForbidden, map[string]any{"error": "export requires additional approval"})
			return nil, false
		}
		names, err := h.approvals.Use(r.Context(), req.ApprovalIDs, Approval{
			Requester: principal.Name, RecipientFP: RecipientFingerprint(pub),
			TokensSHA256: ExportDigest(req.Tokens), Rows: len(req.Tokens),
		}, time.Now().UTC())
		if errors.Is(err, ErrApprovalInvalid) {
			h.log.Warn("export denied: approval ids", "principal", principal.Name)
			h.respond(w, http.StatusForbidden, map[string]any{"error": "export requires additional approval: " + err.Error()})
			return nil, false
		}
		if err != nil {
			h.log.Error("export approvals unavailable", "error", err)
			h.respond(w, http.StatusServiceUnavailable, map[string]any{"error": "export approvals unavailable"})
			return nil, false
		}
		return names, true
	}
	return nil, true
}
