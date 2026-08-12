// Package keys holds key material off the Go heap and enforces the capability
// split that section 4 of the design rests on.
//
// Two keys exist, and the whole two-independent-compromises property depends on
// no single process holding both:
//
//	k_index  the tokenize service has it, the vault service must never see it
//	DEK      the vault service has it, the tokenize service must never see it
//
// When Vault performed the crypto that split was enforced by key policy —
// encrypt-without-decrypt on the DEK. Holding raw key material removes that
// option, so the design falls back to a process boundary. This package makes
// the boundary visible in the type system as well: a Ring is constructed for
// one purpose and physically refuses to load a key for the other. That does not
// stop a determined compromise of the host, but it does stop the failure mode
// that actually happens — someone adding a DEK fetch to the high-volume service
// because it was convenient.
package keys

import (
	"errors"
	"fmt"
)

// Purpose identifies which of the two keys a piece of material is.
type Purpose string

const (
	// PurposeIndex is k_index, the HMAC key behind pan_hmac. Held by the HMAC
	// service only.
	PurposeIndex Purpose = "k_index"

	// PurposeDEK is the data encryption key behind pan_ct. Held by the vault
	// service only.
	PurposeDEK Purpose = "dek"

	// PurposeFPE is the FF1 key behind format-preserving tokenization of PII
	// columns. Held by the inline tokenization stage on the extract host, and by
	// nothing else.
	//
	// It is a third, independent key rather than a reuse of either of the other
	// two, and the separation is the point. k_index and the DEK are the two
	// halves of the PAN vault's compromise argument; FPE covers a different
	// class of data on a different host with a different reversibility property.
	// Deriving it from either would couple a stateless OSS path to the vault's
	// key hierarchy and give a single compromise more reach than it should have.
	//
	// Note that this key is genuinely more dangerous than the other two in one
	// respect: FF1 output is reversible, so whoever holds this key can recover
	// every value it ever tokenized. The vault's random surrogates have no such
	// property. See core/fpe.
	PurposeFPE Purpose = "k_fpe"
)

// Size is the length of both keys. HMAC-SHA256 and AES-256-GCM-SIV both take
// 32 bytes, which is what makes "two keys, 64 bytes" in section 11 literal.
const Size = 32

var (
	// ErrNotLocked means the material could not be pinned into physical
	// memory and may therefore be written to swap.
	ErrNotLocked = errors.New("keys: key material is not locked into memory")

	// ErrPurpose means a Ring was asked for a key it is not permitted to hold.
	ErrPurpose = errors.New("keys: ring is not permitted to hold this key")

	// ErrDestroyed means the key has already been zeroized.
	ErrDestroyed = errors.New("keys: key has been destroyed")
)

// Key is one version of one key, held in a locked off-heap region.
//
// Bytes returns a slice into that region. Callers must not copy it, must not
// convert it to a string, and must not retain it past Destroy. Every consumer
// in this repository — the HMAC hasher, the AEAD constructor — takes the slice,
// derives its internal state, and does not keep the slice itself.
type Key struct {
	purpose Purpose
	version int

	region    []byte // the full mapping, page-rounded
	buf       []byte // region[:Size]
	locked    bool
	destroyed bool
}

// Purpose reports which key this is.
func (k *Key) Purpose() Purpose { return k.purpose }

// Version reports the Vault key version. Rotation runs two versions
// concurrently — see section 10 — so nothing may assume there is only one.
func (k *Key) Version() int { return k.version }

// Locked reports whether the material is pinned out of swap.
func (k *Key) Locked() bool { return k.locked }

// Bytes returns the key material. It panics after Destroy rather than returning
// zeros, because a zero key silently produces valid-looking but wrong HMACs,
// and a batch of 10M rows indexed under a zero key is not a failure anyone
// wants to discover later.
func (k *Key) Bytes() []byte {
	if k.destroyed {
		panic("keys: Bytes called on a destroyed key")
	}
	return k.buf
}

// Destroy zeroizes the material and releases the mapping. It is idempotent.
//
// Section 11 defines the key window: fetch at run start, zeroize at run end, so
// that between runs the key is absent from memory entirely. Destroy is the
// second half of that, and every path that fetches a key must defer it.
func (k *Key) Destroy() error {
	if k.destroyed {
		return nil
	}
	k.destroyed = true

	clear(k.region)
	buf, locked := k.region, k.locked
	k.region, k.buf = nil, nil

	return freeRegion(buf, locked)
}

// Ring loads keys for exactly one purpose.
//
// A service constructs its Ring once at startup from its own configuration. The
// tokenize service builds NewRing(PurposeIndex) and there is no code path by
// which it can obtain a DEK; the vault service is the mirror image.
type Ring struct {
	permitted Purpose
	// requireLocked fails Load when the material cannot be pinned out of
	// swap. Production sets this; the macOS development loop does not, since
	// mlock there needs privileges the design does not ask developers to hold.
	requireLocked bool
}

// NewRing returns a Ring restricted to one purpose. requireLocked should be
// true in every deployed configuration.
func NewRing(permitted Purpose, requireLocked bool) (*Ring, error) {
	switch permitted {
	case PurposeIndex, PurposeDEK, PurposeFPE:
	default:
		return nil, fmt.Errorf("keys: unknown purpose %q", permitted)
	}
	return &Ring{permitted: permitted, requireLocked: requireLocked}, nil
}

// Permitted reports which purpose this ring may hold.
func (r *Ring) Permitted() Purpose { return r.permitted }

// Load copies material into a locked off-heap region and zeroizes the source.
//
// The source is expected to be the buffer a Vault client decoded into. Load
// takes ownership of clearing it, so that the transient heap copy created by
// the HTTP and JSON layers has as short a life as the code can give it. That
// copy is a real residual: the response body, the JSON decoder's scratch
// buffers and any base64 intermediate all touch the key before it reaches here,
// and none of them is under this package's control. See docs/deviations.md.
func (r *Ring) Load(purpose Purpose, version int, src []byte) (*Key, error) {
	defer clear(src)

	if purpose != r.permitted {
		return nil, fmt.Errorf("%w: ring permits %q, asked for %q",
			ErrPurpose, r.permitted, purpose)
	}
	if len(src) != Size {
		return nil, fmt.Errorf("keys: %s v%d is %d bytes, want %d",
			purpose, version, len(src), Size)
	}
	if version < 1 {
		return nil, fmt.Errorf("keys: %s has invalid version %d", purpose, version)
	}
	if allZero(src) {
		// An all-zero key is what an uninitialised buffer, a failed decode or
		// a misconfigured mock produces. It is a valid HMAC and AES key, so
		// nothing downstream would notice.
		return nil, fmt.Errorf("keys: %s v%d is all zeroes", purpose, version)
	}

	region, locked, err := allocRegion(Size)
	if err != nil && !errors.Is(err, ErrNotLocked) {
		return nil, err
	}
	if errors.Is(err, ErrNotLocked) && r.requireLocked {
		if region != nil {
			clear(region)
			_ = freeRegion(region, false)
		}
		return nil, err
	}

	copy(region, src)

	return &Key{
		purpose: purpose,
		version: version,
		region:  region,
		buf:     region[:Size],
		locked:  locked,
	}, nil
}

func allZero(b []byte) bool {
	var acc byte
	for _, c := range b {
		acc |= c
	}
	return acc == 0
}
