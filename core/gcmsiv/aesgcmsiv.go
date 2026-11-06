// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package gcmsiv implements AES-GCM-SIV (RFC 8452) with a caller-supplied
// nonce.
//
// # Why this is vendored
//
// The design stores pan_ct as AES-GCM-SIV(DEK, nonce=token, PAN). The nonce is
// the token, which is already unique by database constraint, so it is never
// stored alongside the ciphertext and RFC 8452's key derivation binds each
// ciphertext to its own token for free.
//
// No Go implementation exposes that. The standard library has no GCM-SIV.
// Tink's public aead/subtle.AESGCMSIV generates a random nonce internally and
// prepends it to the ciphertext, and the underlying implementation sits under
// internal/ where it cannot be imported. github.com/secure-io/siv-go has no
// tagged release.
//
// So this package vendors Tink's implementation — reviewed, Wycheproof-tested
// code from Google's crypto team — with the smallest change that expresses the
// design: the nonce is a parameter rather than generated, and it is not written
// into the output.
//
// # What was changed
//
// Every deviation from upstream is marked with a MODIFIED comment. The
// primitives — derive_keys, POLYVAL, the tag computation and the non-standard
// CTR counter — are untouched, which is what the RFC 8452 and Wycheproof
// vectors in the tests actually exercise.
//
// Upstream: github.com/tink-crypto/tink-go/v2@v2.7.0
// internal/aead/aesgcmsiv.go and internal/aead/polyval.go. See LICENSE-tink.
//
// # Key material caveat
//
// aes.NewCipher expands the key into a schedule on the Go heap, which this
// package cannot prevent and which the mlock'd key buffers in core/keys
// therefore do not fully cover. See docs/deviations.md.
package gcmsiv

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const (
	// NonceSize is the nonce length required by RFC 8452.
	//
	// MODIFIED: renamed from AESGCMSIVNonceSize to satisfy cipher.AEAD naming.
	NonceSize = 12

	// aesgcmsivBlockSize is the block size that AES-GCM-SIV uses. This is the
	// size for the tag, the KDF etc.
	// Note: this value is the same as AES block size.
	aesgcmsivBlockSize = 16

	// TagSize is the byte-length of the authentication tag produced by
	// AES-GCM-SIV.
	//
	// MODIFIED: renamed from AESGCMSIVTagSize.
	TagSize = aesgcmsivBlockSize

	// aesgcmsivPolyvalSize is the byte-length of result produced by the
	// POLYVAL function.
	aesgcmsivPolyvalSize = aesgcmsivBlockSize

	maxAESGCMSIVKeySize = 32
)

// ErrOpen is returned when authentication fails. It is deliberately the same
// value for every failure mode — bad tag, wrong key, truncated input — so that
// nothing about which check failed reaches a caller or a log line.
var ErrOpen = errors.New("gcmsiv: message authentication failed")

// AEAD is an AES-GCM-SIV instance bound to one key.
//
// MODIFIED: renamed from AESGCMSIV. Safe for concurrent use: Seal and Open
// derive per-nonce keys into stack locals and never mutate the receiver, which
// the batch paths rely on to share one instance across a worker pool.
type AEAD struct {
	block   cipher.Block
	keySize int
}

var _ cipher.AEAD = (*AEAD)(nil)

// New returns an AES-GCM-SIV AEAD. The key must be 16 or 32 bytes, selecting
// AES-128 or AES-256.
//
// MODIFIED: renamed from NewAESGCMSIV; ValidateAESKeySize inlined from Tink's
// internal/aead/aead.go rather than pulling in another internal package.
func New(key []byte) (*AEAD, error) {
	switch len(key) {
	case 16, 32:
	default:
		return nil, fmt.Errorf("gcmsiv: invalid AES key size; want 16 or 32, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("gcmsiv: failed to create block cipher: %v", err)
	}
	return &AEAD{block: block, keySize: len(key)}, nil
}

// NonceSize implements cipher.AEAD.
func (a *AEAD) NonceSize() int { return NonceSize }

// Overhead implements cipher.AEAD.
func (a *AEAD) Overhead() int { return TagSize }

// Seal encrypts plaintext, authenticates it together with additionalData, and
// appends ciphertext||tag to dst.
//
// The nonce is supplied by the caller and is NOT written to the output — the
// caller is responsible for being able to reproduce it at Open time. In this
// platform the nonce is derived from the token, which is stored as the primary
// key of the row the ciphertext lives in.
//
// Seal panics on a wrong-sized nonce, per the cipher.AEAD contract: the nonce
// is derived internally from a token, so a bad length is a programming error
// and not a condition any caller could handle.
//
// MODIFIED: was Encrypt(dst, plaintext, associatedData). The nonce is now a
// parameter instead of being drawn from crypto/rand, it is no longer prefixed
// to the output, dst grows by append instead of requiring pre-reserved
// capacity, and the signature matches cipher.AEAD.
func (a *AEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSize {
		panic("gcmsiv: incorrect nonce length given to AES-GCM-SIV")
	}
	if len(plaintext) > math.MaxInt32-NonceSize-TagSize {
		panic("gcmsiv: plaintext too large")
	}
	if len(additionalData) > math.MaxInt32 {
		panic("gcmsiv: additional data too large")
	}

	ret, out := sliceForAppend(dst, len(plaintext)+TagSize)
	ct, tag := out[:len(plaintext)], out[len(plaintext):]

	var authKeyData [aesgcmsivBlockSize]byte
	var encKeyData [maxAESGCMSIVKeySize]byte
	authKey := authKeyData[:]
	encKey := encKeyData[:a.keySize]
	a.deriveKeys(nonce, authKey, encKey)

	// One AES instance of the derived encryption key serves both the tag and
	// the keystream. The two were built separately, each an expansion of the
	// same key, which with the heap-allocated POLYVAL made nine allocations a
	// PAN; the vault's profile under load was mostly the collector.
	encBlock, err := aes.NewCipher(encKey)
	if err != nil {
		panic("gcmsiv: " + err.Error())
	}
	polyval := a.computePolyval(authKey, plaintext, additionalData)
	computeTagWith(encBlock, polyval[:], nonce, tag)

	if err := aesCTRWith(encBlock, tag, plaintext, ct); err != nil {
		// Unreachable: lengths and key size are already established above.
		panic("gcmsiv: " + err.Error())
	}

	// The derived keys are per-nonce, but they are still key material.
	clear(authKeyData[:])
	clear(encKeyData[:])

	return ret
}

// Open authenticates ciphertext together with additionalData, decrypts it, and
// appends the plaintext to dst.
//
// On authentication failure it returns ErrOpen and any speculatively decrypted
// bytes are zeroed rather than handed back. That matters more here than in a
// generic AEAD: the speculative plaintext is a PAN.
//
// MODIFIED: was Decrypt(ciphertext, associatedData), which read the nonce from
// a prefix of the ciphertext and allocated a fresh plaintext buffer on every
// call. The nonce is now a parameter, output appends to dst so bulk
// detokenization can reuse a per-worker buffer, and the failure path zeroes the
// decrypted bytes.
func (a *AEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		panic("gcmsiv: incorrect nonce length given to AES-GCM-SIV")
	}
	if len(ciphertext) < TagSize || len(ciphertext) > math.MaxInt32 {
		return nil, ErrOpen
	}
	if len(additionalData) > math.MaxInt32 {
		return nil, ErrOpen
	}

	tag := ciphertext[len(ciphertext)-TagSize:]
	ct := ciphertext[:len(ciphertext)-TagSize]

	var authKeyData [aesgcmsivBlockSize]byte
	var encKeyData [maxAESGCMSIVKeySize]byte
	authKey := authKeyData[:]
	encKey := encKeyData[:a.keySize]
	a.deriveKeys(nonce, authKey, encKey)

	ret, out := sliceForAppend(dst, len(ct))
	encBlock, err := aes.NewCipher(encKey)
	if err != nil {
		panic("gcmsiv: " + err.Error())
	}
	if err := aesCTRWith(encBlock, tag, ct, out); err != nil {
		panic("gcmsiv: " + err.Error())
	}

	polyval := a.computePolyval(authKey, out, additionalData)
	var expected [TagSize]byte
	computeTagWith(encBlock, polyval[:], nonce, expected[:])

	clear(authKeyData[:])
	clear(encKeyData[:])

	if subtle.ConstantTimeCompare(expected[:], tag) != 1 {
		clear(out)
		return nil, ErrOpen
	}
	return ret, nil
}

// deriveKeys implements the `derive_keys` function described by RFC 8452.
//
// It uses the key and nonce to derive authentication key and encryption key,
// which are written to authKey and encKey respectively.
//
// MODIFIED: the three size checks became caller invariants — every call site is
// in this file and passes fixed-size stack buffers — so this no longer returns
// an error. The derivation itself is unchanged.
func (a *AEAD) deriveKeys(nonce, authKey, encKey []byte) {
	var nonceBlock [aesgcmsivBlockSize]byte
	copy(nonceBlock[aesgcmsivBlockSize-NonceSize:], nonce)

	const counterSize = 4 // aesgcmsivBlockSize - NonceSize

	var encBlock [aesgcmsivBlockSize]byte
	kdfAes := func(counter uint32, dst []byte) {
		binary.LittleEndian.PutUint32(nonceBlock[:counterSize], counter)
		a.block.Encrypt(encBlock[:], nonceBlock[:])
		copy(dst, encBlock[0:8])
	}

	kdfAes(0, authKey[0:8])
	kdfAes(1, authKey[8:16])
	kdfAes(2, encKey[0:8])
	kdfAes(3, encKey[8:16])
	if a.keySize == 32 {
		kdfAes(4, encKey[16:24])
		kdfAes(5, encKey[24:32])
	}
	clear(encBlock[:])
}

// MODIFIED: returns a fixed-size array rather than a heap-allocated slice, and
// no longer returns an error — NewPolyval only fails on a wrong-sized key, and
// authKey is a fixed-size buffer produced by deriveKeys.
func (a *AEAD) computePolyval(authKey, pt, ad []byte) [aesgcmsivPolyvalSize]byte {
	var lengthBlock [aesgcmsivBlockSize]byte
	binary.LittleEndian.PutUint64(lengthBlock[:8], uint64(len(ad))*8)
	binary.LittleEndian.PutUint64(lengthBlock[8:], uint64(len(pt))*8)

	// The POLYVAL state lives on the stack: NewPolyval returns it behind an
	// interface, which puts it on the heap once per call.
	p := polyval{key: fieldElement{
		lo: binary.LittleEndian.Uint64(authKey[:8]),
		hi: binary.LittleEndian.Uint64(authKey[8:]),
	}}
	p.Update(ad)
	p.Update(pt)
	p.Update(lengthBlock[:])
	return p.Finish()
}

// MODIFIED: size checks became caller invariants, so no error return. The
// computation is unchanged.
func (a *AEAD) computeTag(polyval, nonce, encKey, out []byte) {
	block, err := aes.NewCipher(encKey)
	if err != nil {
		panic("gcmsiv: " + err.Error())
	}
	computeTagWith(block, polyval, nonce, out)
}

// computeTagWith is computeTag over an AES instance the caller already holds.
func computeTagWith(block cipher.Block, polyval, nonce, out []byte) {
	subtle.XORBytes(polyval, polyval, nonce)
	polyval[aesgcmsivPolyvalSize-1] &= 0x7f
	block.Encrypt(out, polyval)
}

// aesCTR implements the AES-CTR operation in AES-GCM-SIV, writing the result to
// out.
//
// NOTE: This is from RFC 8452. The counter incrementation is different from
// standard AES-CTR. Arguments in and out must have the same length.
//
// Unmodified from upstream apart from the constant renames and the final clear.
func aesCTR(key, tag, in, out []byte) error {
	if len(out) != len(in) {
		return fmt.Errorf("gcmsiv: output buffer should have the same length as input buffer; got %d, want %d", len(out), len(in))
	}
	if len(tag) != TagSize {
		return fmt.Errorf("gcmsiv: incorrect IV size for stream cipher")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("gcmsiv: failed to create block cipher, error: %v", err)
	}
	return aesCTRWith(block, tag, in, out)
}

// aesCTRWith is aesCTR over an AES instance the caller already holds.
func aesCTRWith(block cipher.Block, tag, in, out []byte) error {
	if len(out) != len(in) {
		return fmt.Errorf("gcmsiv: output buffer should have the same length as input buffer; got %d, want %d", len(out), len(in))
	}
	if len(tag) != TagSize {
		return fmt.Errorf("gcmsiv: incorrect IV size for stream cipher")
	}

	var counter [aesgcmsivBlockSize]byte
	copy(counter[:], tag)
	counter[aesgcmsivBlockSize-1] |= 0x80
	counterInc := binary.LittleEndian.Uint32(counter[0:4])

	outputIdx := 0
	var keystreamBlock [aesgcmsivBlockSize]byte
	for len(in) > 0 {
		block.Encrypt(keystreamBlock[:], counter[:])
		counterInc++
		binary.LittleEndian.PutUint32(counter[0:4], counterInc)
		n := subtle.XORBytes(out[outputIdx:], in, keystreamBlock[:])
		outputIdx += n
		in = in[n:]
	}
	clear(keystreamBlock[:])
	return nil
}

// sliceForAppend extends in by n bytes and returns both the extended slice and
// the newly added region. This is the same helper the standard library's AEAD
// implementations use.
//
// MODIFIED: added. Upstream required the caller to pre-reserve capacity.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}
