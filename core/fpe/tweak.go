package fpe

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Scope controls how far a deterministic ciphertext links.
//
// FF1 is deterministic by design — that is what preserves join keys — but
// determinism has a reach, and the reach is a policy decision rather than a
// cryptographic one. The same phone number tokenized under the same key and the
// same tweak produces the same output in every dataset it appears in, which
// makes cross-dataset correlation possible for anyone holding both datasets.
// That is sometimes exactly what is wanted and sometimes a privacy leak nobody
// chose.
//
// The tweak is what decides it. Scope names the three answers, and the contract
// carries the choice per column so that linkage is opted into rather than
// inherited.
type Scope string

const (
	// ScopeShared gives every dataset the same tweak, so a value tokenizes
	// identically platform-wide and joins work everywhere. Maximum utility,
	// maximum linkage. Choose it deliberately.
	ScopeShared Scope = "shared"

	// ScopeDataset confines determinism to one dataset. Joins inside the
	// dataset still work; the same value in another dataset is unrelated.
	ScopeDataset Scope = "dataset"

	// ScopeColumn confines determinism to one column of one dataset. No
	// linkage survives outside it — the safest default, and the right one
	// unless a join actually requires otherwise.
	ScopeColumn Scope = "column"
)

// ErrScope means the scope was not one of the three defined values. There is no
// default: a contract that omits the scope is a contract whose linkage nobody
// decided, and guessing on the caller's behalf is how the opt-in quietly becomes
// an opt-out.
var ErrScope = errors.New("fpe: tweak scope must be shared, dataset or column")

// TweakSpec identifies what a tweak is derived from.
type TweakSpec struct {
	Scope   Scope
	Dataset string // ignored for ScopeShared
	Column  string // used only for ScopeColumn
}

// Tweak derives the tweak bytes for a spec.
//
// The tweak is not secret and takes no key: SP 800-38G treats it as public
// input, and deriving it from a plain hash of a canonical label means anyone
// auditing a run can recompute it and confirm which scope was actually applied.
// A keyed derivation would hide that for no security gain.
//
// The label is length-delimited rather than concatenated. Joining fields with a
// separator lets ("ab", "c") and ("a", "bc") collide, which would silently merge
// two columns' token spaces — the exact failure the scope exists to prevent.
func (s TweakSpec) Tweak() ([]byte, error) {
	var parts []string
	switch s.Scope {
	case ScopeShared:
		parts = []string{"shared"}
	case ScopeDataset:
		if s.Dataset == "" {
			return nil, fmt.Errorf("%w: dataset scope needs a dataset name", ErrScope)
		}
		parts = []string{"dataset", s.Dataset}
	case ScopeColumn:
		if s.Dataset == "" || s.Column == "" {
			return nil, fmt.Errorf("%w: column scope needs a dataset and a column name", ErrScope)
		}
		parts = []string{"column", s.Dataset, s.Column}
	default:
		return nil, fmt.Errorf("%w: got %q", ErrScope, s.Scope)
	}

	h := sha256.New()
	h.Write([]byte("snook/fpe/tweak/v1"))
	for _, p := range parts {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		h.Write(n[:])
		h.Write([]byte(p))
	}
	return h.Sum(nil), nil
}

// String renders the spec the way it should appear in a manifest: readable, and
// unambiguous about what was actually scoped.
func (s TweakSpec) String() string {
	switch s.Scope {
	case ScopeShared:
		return "shared"
	case ScopeDataset:
		return "dataset:" + s.Dataset
	case ScopeColumn:
		return "column:" + s.Dataset + "." + s.Column
	default:
		return "invalid:" + string(s.Scope)
	}
}

// ParseScope converts a contract value into a Scope, rejecting anything else.
func ParseScope(s string) (Scope, error) {
	switch Scope(strings.TrimSpace(strings.ToLower(s))) {
	case ScopeShared:
		return ScopeShared, nil
	case ScopeDataset:
		return ScopeDataset, nil
	case ScopeColumn:
		return ScopeColumn, nil
	default:
		return "", fmt.Errorf("%w: got %q", ErrScope, s)
	}
}
