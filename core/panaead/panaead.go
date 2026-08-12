// Package panaead provides the authenticated cipher behind pan_ct.
//
// # Why AES-GCM and not AES-GCM-SIV
//
// The design originally specified AES-GCM-SIV (RFC 8452), chosen for
// nonce-misuse resistance. That choice was cryptographically sound and is being
// changed for one reason: **AES-GCM-SIV is not a FIPS-approved mode.** It was
// submitted to NIST in 2019 and remains unapproved; it is absent from OpenSSL's
// FIPS provider for the same reason. A platform that claims FIPS 140-3 cannot
// encrypt the most sensitive ciphertext it holds with an unapproved mode.
//
// AES-GCM is approved under SP 800-38D, and — importantly — it comes from the
// Go Cryptographic Module, which holds CMVP certificate #5247. Build with
// GOFIPS140=v1.0.0 and the cipher underneath pan_ct is performed by a validated
// module. GCM-SIV could never have that property, because there is nothing to
// validate it against.
//
// # Why GCM is safe here, given that nonce reuse destroys it
//
// This is the question the switch turns on, and it deserves a direct answer
// rather than a reassurance.
//
// GCM fails catastrophically on nonce reuse: repeating a (key, nonce) pair
// across two different plaintexts leaks the GHASH subkey H, which enables
// forgery of arbitrary messages, and XORs the two plaintexts together. GCM-SIV
// was designed to survive exactly that. Giving up misuse resistance is only
// acceptable if reuse is structurally impossible rather than merely unlikely.
//
// Here it is structurally impossible, for three reasons that hold together:
//
//  1. The nonce is the token, and tokens are unique by database constraint —
//     PRIMARY KEY (token) on the vault table. Uniqueness is enforced at insert,
//     not assumed from the 64-bit random draw. A collision is rejected, not
//     silently accepted.
//  2. The token-to-PAN binding is immutable for life. A token is assigned once
//     and maps to exactly one PAN forever, so a given nonce is never presented
//     with a second, different plaintext. Re-encrypting the same row under the
//     same key reproduces the identical ciphertext, which is deterministic
//     rather than leaky.
//  3. DEK rotation changes the key, not the token. The same nonce under a new
//     DEK version is a different (key, nonce) pair, which is exactly what the
//     rule requires.
//
// # What the switch costs
//
// Honest accounting: the PRIMARY KEY (token) constraint changes status. Under
// GCM-SIV it was a backstop — a repeated token would have been survivable.
// Under GCM it is load-bearing: it is the control that prevents catastrophe.
// Anything that would weaken it — a token generator that skips the insert
// check, a bulk load that disables constraints, a restore that merges two
// vaults — is now a cryptographic failure rather than a data-integrity one, and
// should be reviewed in that light.
//
// # What the switch keeps
//
// The property the design wanted from binding the nonce to the token survives.
// GCM derives its initial counter block from the IV and the tag covers it, so
// decrypting a row under the wrong token fails authentication rather than
// returning another card's PAN. Shuffled rows still produce errors, not
// cross-contamination.
//
// Sizes are unchanged: a 12-byte nonce and a 16-byte tag, matching what
// GCM-SIV used, so pan_ct keeps its stored width and the schema does not move.
package panaead

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

const (
	// NonceSize is GCM's recommended nonce length, 96 bits. SP 800-38D treats
	// this size as the default construction; other lengths are permitted but go
	// through an extra GHASH derivation and buy nothing here, since the token
	// fits.
	NonceSize = 12

	// TagSize is the authentication tag length, 128 bits — the full tag. GCM
	// permits truncation and this does not truncate: a shortened tag weakens
	// forgery resistance for two bytes a row.
	TagSize = 16

	// KeySize is the DEK width, matching keys.Size.
	KeySize = 32
)

// New returns the AEAD for a DEK.
//
// The returned value is the standard library's GCM, which is what places this
// operation inside the Go Cryptographic Module when built with GOFIPS140. Do not
// substitute a third-party GCM for it: the validation is the point.
func New(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("panaead: DEK must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("panaead: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("panaead: %w", err)
	}
	if gcm.NonceSize() != NonceSize || gcm.Overhead() != TagSize {
		// Belt and braces on the stored-width assumption in pg.PanCTLen: if a
		// future standard library changed either, the schema would be wrong and
		// silent truncation is not an acceptable way to find out.
		return nil, fmt.Errorf("panaead: unexpected GCM geometry: nonce %d, tag %d",
			gcm.NonceSize(), gcm.Overhead())
	}
	return gcm, nil
}
