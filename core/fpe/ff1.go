// Package fpe implements FF1 format-preserving encryption from NIST SP 800-38G.
//
// # Why this exists, given that the design rejected FPE
//
// tokenization-design.md rejects FPE as the tokenization function for PANs, and
// that rejection stands: a derived token is reversible by anyone who obtains the
// key, so PAN tokenization remains a random vault-assigned surrogate with an
// HMAC lookup index. Nothing here changes that.
//
// FPE exists for a different job. The Snook ingestion platform tokenizes two
// classes of data: `pci`, which takes the vault path and its irreversible random
// surrogate, and `pii` — phone numbers, SIN, account numbers — where the
// objective is format preservation and statelessness rather than descoping.
// High-cardinality PII would grow the vault without bound, deterministic output
// is what preserves join keys, and downstream format validation has to keep
// passing. That is what FF1 is for, and why it ships in the OSS core while the
// vault does not.
//
// The distinction to hold on to: a vault token is a *pointer* and reveals
// nothing; an FF1 ciphertext is a *ciphertext* and is reversible with the key.
// Anything relying on irreversibility must not use this package.
//
// # Why this is written rather than imported
//
// It ships in the OSS core and is given away, so a dependency whose licence
// could complicate that is a liability. FF1 is also small enough to own: a
// CBC-MAC PRF and a ten-round Feistel network over AES, which is less code than
// the machinery required to vendor and track someone else's.
//
// # FIPS status
//
// FF1 is an approved mode: SP 800-38G specifies it, and the draft Rev 1 carries
// it forward after FF3 was broken by the Durak-Vaudenay attack and revised to
// FF3-1. Choosing FF1 over FF3 is deliberate.
//
// Dedicated CAVP testing for format-preserving encryption has historically not
// been available. The established pathway is to CAVP-validate the underlying AES
// and then vendor-affirm conformance to SP 800-38G — which is open to an
// implementation written from scratch, because the affirmation is about
// conformance to the specification, and the known-answer vectors in ff1_test.go
// are what evidences it. Verify the current ACVP position before repeating any
// of this to a customer; NIST adds algorithms over time.
//
// What this package does not do is decide whether the running build is
// validated. That is a property of the build and its operational environment,
// not of this source, and FIPSValidated exists so nothing has to guess. See
// ~/Desktop/Snook/fips-posture.md.
//
// # What this is not
//
// Not safe on small domains. SP 800-38G requires radix^n >= 1,000,000 and this
// package enforces it. The requirement is not bureaucratic: FPE on a small
// domain is a permutation an attacker can enumerate.
//
// Not a substitute for the vault. FF1 output is reversible with the key. Nothing
// that needs irreversibility — anything descoping-critical — may use it.
package fpe

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// rounds is the Feistel round count. SP 800-38G fixes it at 10 for FF1; it is
// not a tuning parameter and reducing it breaks the security argument.
const rounds = 10

// MinDomain is the smallest permitted domain size. SP 800-38G requires
// radix^minlen >= 1,000,000 — for decimal digits that means at least six.
//
// This matters more than it looks for PAN-shaped data. Encrypting only the
// middle digits of a 16-digit PAN while preserving a 6-digit BIN and the last
// four leaves exactly six digits, which sits precisely on this floor. Preserving
// any more structure than that puts the domain below it, and the call fails
// rather than producing a weak permutation.
const MinDomain = 1_000_000

var (
	// ErrRadix means the radix is outside the range SP 800-38G permits.
	ErrRadix = errors.New("fpe: radix must be between 2 and 65536")

	// ErrDomain means radix^n is below MinDomain. The input is too short to
	// encrypt safely at this radix.
	ErrDomain = errors.New("fpe: domain too small, radix^len must be at least 1000000")

	// ErrNumeral means an input numeral is not less than the radix.
	ErrNumeral = errors.New("fpe: numeral out of range for radix")

	// ErrKeySize means the key was not a valid AES key length.
	ErrKeySize = errors.New("fpe: key must be 16, 24 or 32 bytes")
)

// FF1 is a configured cipher: one key, one radix. It is safe for concurrent use;
// no state is carried between calls, and the tweak is supplied per call because
// tweak scope is a per-column contract decision rather than a property of the
// key. See tweak.go.
type FF1 struct {
	block cipher.Block
	radix uint32
}

// New returns an FF1 cipher over the given radix.
//
// The key is used to construct an AES block cipher and is not retained: callers
// holding key material from core/keys can pass the locked slice directly and
// destroy it afterwards without affecting this value.
// A failed power-on self-test makes this return ErrSelfTest and hand back
// nothing: a module in an error state offers no services. See selftest.go.
func New(key []byte, radix int) (*FF1, error) {
	if selfTestErr != nil {
		return nil, selfTestErr
	}
	return newUnchecked(key, radix)
}

// newUnchecked is New without the self-test gate, for use by the self-test
// itself. Nothing else should call it.
func newUnchecked(key []byte, radix int) (*FF1, error) {
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, ErrKeySize
	}
	if radix < 2 || radix > 65536 {
		return nil, ErrRadix
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("fpe: %w", err)
	}
	return &FF1{block: block, radix: uint32(radix)}, nil
}

// Radix reports the radix this cipher was constructed for.
func (f *FF1) Radix() int { return int(f.radix) }

// Encrypt enciphers x under the given tweak, returning a slice of the same
// length over the same alphabet.
//
// The tweak is not a key and is not secret. It scopes determinism: the same
// value under a different tweak enciphers differently, which is how cross-dataset
// linkage becomes an explicit choice rather than an accident.
func (f *FF1) Encrypt(tweak []byte, x []uint16) ([]uint16, error) {
	return f.round(tweak, x, false)
}

// Decrypt is the inverse of Encrypt under the same key, radix and tweak.
func (f *FF1) Decrypt(tweak []byte, x []uint16) ([]uint16, error) {
	return f.round(tweak, x, true)
}

// round runs the Feistel network in either direction. Encryption and decryption
// differ in three places — the round order, which half feeds Q, and the sign of
// the modular step — and keeping them in one function keeps those three in view
// of each other. Splitting them invites the classic bug where a change lands on
// one side only.
func (f *FF1) round(tweak []byte, x []uint16, invert bool) ([]uint16, error) {
	n := len(x)
	if err := f.validate(x); err != nil {
		return nil, err
	}

	t := len(tweak)
	radix := big.NewInt(int64(f.radix))

	u := n / 2
	v := n - u

	a := make([]uint16, u)
	b := make([]uint16, v)
	copy(a, x[:u])
	copy(b, x[u:])

	// b_len is the byte width of NUM_radix of a half. SP 800-38G writes this as
	// ceil(ceil(v * log2(radix)) / 8); computing it through big.Int rather than
	// floating-point log2 avoids a rounding error at exact powers of two, where
	// the float form can land a byte wide.
	maxHalf := new(big.Int).Exp(radix, big.NewInt(int64(v)), nil)
	bLen := (new(big.Int).Sub(maxHalf, big.NewInt(1)).BitLen() + 7) / 8
	d := 4*((bLen+3)/4) + 4

	p := make([]byte, 16)
	p[0], p[1], p[2] = 1, 2, 1
	p[3] = byte(f.radix >> 16) // [radix]^3, big-endian
	p[4] = byte(f.radix >> 8)
	p[5] = byte(f.radix)
	p[6] = 10
	p[7] = byte(u % 256)
	binary.BigEndian.PutUint32(p[8:12], uint32(n))
	binary.BigEndian.PutUint32(p[12:16], uint32(t))

	modU := new(big.Int).Exp(radix, big.NewInt(int64(u)), nil)
	modV := new(big.Int).Exp(radix, big.NewInt(int64(v)), nil)

	// (-t - bLen - 1) mod 16, kept non-negative.
	pad := ((-t-bLen-1)%16 + 16) % 16

	q := make([]byte, 0, t+pad+1+bLen)
	y := new(big.Int)
	c := new(big.Int)

	for i := 0; i < rounds; i++ {
		step := i
		if invert {
			step = rounds - 1 - i
		}

		// Encryption feeds B into the round function and decryption feeds A:
		// the halves have already been swapped by the time decryption runs, so
		// this is the same value in both directions.
		src := b
		if invert {
			src = a
		}

		q = q[:0]
		q = append(q, tweak...)
		q = append(q, make([]byte, pad)...)
		q = append(q, byte(step))
		q = numAppend(q, src, f.radix, bLen)

		s := f.expand(p, q, d)
		y.SetBytes(s)

		m := v
		mod := modV
		if step%2 == 0 {
			m = u
			mod = modU
		}

		if invert {
			c.Sub(numOf(b, f.radix), y)
		} else {
			c.Add(numOf(a, f.radix), y)
		}
		c.Mod(c, mod) // big.Int.Mod is Euclidean, so this is non-negative.

		out := strOf(c, f.radix, m)
		if invert {
			b = a
			a = out
		} else {
			a = b
			b = out
		}
	}

	return append(a, b...), nil
}

// expand builds S, the d-byte keystream for one round: PRF(P||Q) followed by as
// many CIPH_K(R xor [j]^16) blocks as d requires.
func (f *FF1) expand(p, q []byte, d int) []byte {
	in := make([]byte, 0, len(p)+len(q))
	in = append(in, p...)
	in = append(in, q...)
	r := f.prf(in)

	s := make([]byte, 0, ((d+15)/16)*16)
	s = append(s, r...)

	blk := make([]byte, aes.BlockSize)
	enc := make([]byte, aes.BlockSize)
	for j := 1; len(s) < d; j++ {
		var counter [aes.BlockSize]byte
		binary.BigEndian.PutUint64(counter[8:], uint64(j))
		for k := range blk {
			blk[k] = r[k] ^ counter[k]
		}
		f.block.Encrypt(enc, blk)
		s = append(s, enc...)
	}
	return s[:d]
}

// prf is CBC-MAC with a zero IV over a whole number of blocks, as SP 800-38G
// defines PRF. The input is always block-aligned by construction: P is 16 bytes
// and Q is padded to a multiple of 16.
func (f *FF1) prf(x []byte) []byte {
	y := make([]byte, aes.BlockSize)
	tmp := make([]byte, aes.BlockSize)
	for i := 0; i < len(x); i += aes.BlockSize {
		for j := 0; j < aes.BlockSize; j++ {
			tmp[j] = y[j] ^ x[i+j]
		}
		f.block.Encrypt(y, tmp)
	}
	return y
}

// validate checks the input against the constraints in SP 800-38G section 5.2.
func (f *FF1) validate(x []uint16) error {
	n := len(x)
	if n < 2 {
		return ErrDomain
	}
	for _, d := range x {
		if uint32(d) >= f.radix {
			return fmt.Errorf("%w: %d >= %d", ErrNumeral, d, f.radix)
		}
	}
	// radix^n >= MinDomain, computed without overflowing for long inputs.
	domain := new(big.Int).Exp(big.NewInt(int64(f.radix)), big.NewInt(int64(n)), nil)
	if domain.Cmp(big.NewInt(MinDomain)) < 0 {
		return fmt.Errorf("%w: %d^%d", ErrDomain, f.radix, n)
	}
	return nil
}

// numOf is NUM_radix: the numeral string read as a big-endian integer.
func numOf(x []uint16, radix uint32) *big.Int {
	r := big.NewInt(int64(radix))
	v := new(big.Int)
	for _, d := range x {
		v.Mul(v, r)
		v.Add(v, big.NewInt(int64(d)))
	}
	return v
}

// numAppend appends NUM_radix(x) to dst as exactly width bytes, big-endian.
func numAppend(dst []byte, x []uint16, radix uint32, width int) []byte {
	buf := make([]byte, width)
	numOf(x, radix).FillBytes(buf) // panics if it does not fit; by construction it does
	return append(dst, buf...)
}

// strOf is STR^m_radix: an integer written as m numerals, zero-padded on the
// left.
func strOf(v *big.Int, radix uint32, m int) []uint16 {
	out := make([]uint16, m)
	r := big.NewInt(int64(radix))
	tmp := new(big.Int).Set(v)
	rem := new(big.Int)
	for i := m - 1; i >= 0; i-- {
		tmp.QuoRem(tmp, r, rem)
		out[i] = uint16(rem.Uint64())
	}
	return out
}
