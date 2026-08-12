// Package token generates and represents tokens.
//
// A token is 8 random bytes assigned once by the vault and never derived from
// the PAN. Section 1 of the design rejects FPE for exactly this reason: a
// derived token means anyone who obtains the key can reverse every token ever
// issued, whereas a random token is a pointer with no relationship to the card.
//
// Tokens are immutable for life. They are the join key across every downstream
// consumer, including files already delivered and partner systems outside our
// control, so rotation never touches them — see section 10.
package token

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"pci.internal/tokenization/core/panaead"
)

// Len is the token width in bytes.
const Len = 8

// ErrInvalid marks a token string that a caller supplied in the wrong shape —
// wrong length, non-hex, or the reserved all-zero value. It is a client error,
// not a server fault: a handler should map it to 400, not 500. Parse wraps every
// rejection with it so the boundary can classify without string-matching.
var ErrInvalid = errors.New("token: invalid")

// Token is a vault-assigned identifier for one PAN.
type Token [Len]byte

// Zero is the reserved invalid token.
//
// Reserving it costs a 2^-64 chance of discarding a perfectly good random value
// and buys an unambiguous "no token here" for every struct field, database
// sentinel and merge-scan miss in the codebase. Without it, the zero value of a
// Token is indistinguishable from a real one.
var Zero Token

// IsZero reports whether t is the reserved invalid token.
func (t Token) IsZero() bool { return t == Zero }

// String renders the token as hex. Safe to log — it carries no information
// about the card.
func (t Token) String() string { return hex.EncodeToString(t[:]) }

// Compare orders tokens bytewise, the order the detokenize path sorts into
// before its merge scan.
func (t Token) Compare(other Token) int {
	for i := range t {
		if t[i] != other[i] {
			if t[i] < other[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Nonce derives the AEAD nonce for this token's pan_ct.
//
// Section 3: the nonce is the token. It is already unique by database
// constraint, so it never repeats and it does not need storing. GCM derives its
// initial counter block from the nonce and the tag covers it, so a row
// decrypted under the wrong token fails authentication rather than returning
// another card's PAN — shuffling rows produces errors, not cross-contamination.
//
// GCM wants 12 bytes and a token is 8, so the value is right-padded with four
// zero bytes. The padding is constant, so distinct tokens still give distinct
// nonces, which is the only property required.
//
// That property is now load-bearing rather than merely desirable. The cipher is
// AES-GCM, not GCM-SIV, and GCM does not survive a repeated (key, nonce) pair —
// see core/panaead for why reuse is structurally impossible here and what would
// break it.
func (t Token) Nonce() [panaead.NonceSize]byte {
	var n [panaead.NonceSize]byte
	copy(n[:], t[:])
	return n
}

// Uint64 returns the token as a big-endian integer, for range partitioning the
// vault table and for bulk detokenize workers to split a token range.
func (t Token) Uint64() uint64 { return binary.BigEndian.Uint64(t[:]) }

// MarshalText renders the token as hex.
//
// Without this a Token reaches JSON as its underlying [8]byte and encodes as an
// array of numbers — valid, unreadable, and a different shape from every other
// place a token appears. encoding/json prefers TextMarshaler, so implementing
// it here makes hex the representation everywhere at once rather than requiring
// each call site to remember String().
func (t Token) MarshalText() ([]byte, error) {
	out := make([]byte, Len*2)
	hex.Encode(out, t[:])
	return out, nil
}

// UnmarshalText parses the hex form, rejecting the reserved zero token.
func (t *Token) UnmarshalText(text []byte) error {
	parsed, err := Parse(string(text))
	if err != nil {
		return err
	}
	*t = parsed
	return nil
}

// Generate returns one token.
//
// crypto/rand only. Section 11 is explicit that a shared math/rand source is
// never acceptable here; UNIQUE(token) remains the backstop, but a predictable
// token is a forgeable token regardless of what the constraint catches.
func Generate() (Token, error) {
	var t Token
	for {
		if _, err := rand.Read(t[:]); err != nil {
			return Zero, fmt.Errorf("token: crypto/rand: %w", err)
		}
		if !t.IsZero() {
			return t, nil
		}
	}
}

// GenerateBatch fills dst with distinct non-zero tokens.
//
// One crypto/rand call for the whole batch rather than one per token: at the
// rates in section 11 the syscall overhead of per-token reads is the dominant
// cost of assignment, and there is no security difference — the reader is the
// same CSPRNG either way.
//
// Distinctness is enforced within the batch rather than left to UNIQUE(token).
// At 500M tokens in a 2^64 space a birthday collision is around 7e-3 over the
// life of the corpus, which is small but not negligible, and a collision that
// reaches Postgres aborts a batch mid-flight instead of being resolved here for
// nothing.
func GenerateBatch(dst []Token) error {
	if len(dst) == 0 {
		return nil
	}

	buf := make([]byte, len(dst)*Len)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Errorf("token: crypto/rand: %w", err)
	}
	for i := range dst {
		copy(dst[i][:], buf[i*Len:])
	}
	clear(buf)

	seen := make(map[Token]struct{}, len(dst))
	for i := range dst {
		for dst[i].IsZero() {
			var err error
			if dst[i], err = Generate(); err != nil {
				return err
			}
		}
		for {
			if _, dup := seen[dst[i]]; !dup {
				break
			}
			var err error
			if dst[i], err = Generate(); err != nil {
				return err
			}
		}
		seen[dst[i]] = struct{}{}
	}
	return nil
}

// Parse decodes a hex token, as it appears in a file or an API request.
func Parse(s string) (Token, error) {
	var t Token
	if len(s) != Len*2 {
		return Zero, fmt.Errorf("%w: %d hex chars, want %d", ErrInvalid, len(s), Len*2)
	}
	if _, err := hex.Decode(t[:], []byte(s)); err != nil {
		return Zero, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if t.IsZero() {
		return Zero, fmt.Errorf("%w: all-zero token is reserved", ErrInvalid)
	}
	return t, nil
}
