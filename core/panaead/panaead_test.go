package panaead

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

// TestGeometryMatchesStoredWidth is the one that protects the schema.
// pg.PanCTLen is pan.PackedLen + TagSize, so if the tag were ever a different
// size than this package claims, every pan_ct write would silently overflow or
// under-fill a fixed-width column.
func TestGeometryMatchesStoredWidth(t *testing.T) {
	a, err := New(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if a.NonceSize() != NonceSize {
		t.Errorf("NonceSize = %d, want %d", a.NonceSize(), NonceSize)
	}
	if a.Overhead() != TagSize {
		t.Errorf("Overhead = %d, want %d", a.Overhead(), TagSize)
	}
}

// TestGeometryUnchangedFromGCMSIV records that the switch away from GCM-SIV did
// not move the stored width. Both use a 12-byte nonce and a 16-byte tag, which
// is why pan_ct and the schema did not have to change.
func TestGeometryUnchangedFromGCMSIV(t *testing.T) {
	if NonceSize != 12 {
		t.Errorf("NonceSize = %d; GCM-SIV used 12 and the schema assumes no change", NonceSize)
	}
	if TagSize != 16 {
		t.Errorf("TagSize = %d; GCM-SIV used 16 and pg.PanCTLen assumes no change", TagSize)
	}
}

func TestKeySize(t *testing.T) {
	for _, n := range []int{0, 16, 24, 31, 33} {
		if _, err := New(make([]byte, n)); err == nil {
			t.Errorf("New with a %d-byte key should fail; the DEK is %d bytes", n, KeySize)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	a, err := New(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0}
	plaintext := []byte("packed-pan-bytes-here-0123")

	ct := a.Seal(nil, nonce, plaintext, nil)
	if len(ct) != len(plaintext)+TagSize {
		t.Fatalf("ciphertext is %d bytes, want %d", len(ct), len(plaintext)+TagSize)
	}
	if bytes.Contains(ct, plaintext) {
		t.Error("plaintext appears verbatim in the ciphertext")
	}

	back, err := a.Open(nil, nonce, ct, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(back, plaintext) {
		t.Errorf("round trip gave %q", back)
	}
}

// TestWrongNonceFails is the property the design asks for by name: a row
// decrypted under the wrong token must fail rather than return another card's
// PAN. Shuffling rows produces errors, not cross-contamination.
func TestWrongNonceFails(t *testing.T) {
	a, err := New(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	right := []byte{1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0}
	wrong := []byte{1, 2, 3, 4, 5, 6, 7, 9, 0, 0, 0, 0} // one token apart

	ct := a.Seal(nil, right, []byte("packed-pan-bytes-here-0123"), nil)
	if _, err := a.Open(nil, wrong, ct, nil); err == nil {
		t.Error("decrypting under the wrong token succeeded; rows are not bound to their token")
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	a, err := New(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0}
	ct := a.Seal(nil, nonce, []byte("packed-pan-bytes-here-0123"), nil)

	for i := range ct {
		bad := append([]byte(nil), ct...)
		bad[i] ^= 0x01
		if _, err := a.Open(nil, nonce, bad, nil); err == nil {
			t.Fatalf("a flipped bit at offset %d was accepted", i)
		}
	}
}

// TestDeterministic documents the property that makes GCM safe in this design.
// The token-to-PAN binding is immutable, so a given (key, nonce) is only ever
// presented with one plaintext — and re-encrypting that same row reproduces the
// identical ciphertext rather than exposing anything. Determinism here is a
// consequence of the invariant, not a weakness.
func TestDeterministic(t *testing.T) {
	key := testKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0}
	pt := []byte("packed-pan-bytes-here-0123")

	if !bytes.Equal(a.Seal(nil, nonce, pt, nil), b.Seal(nil, nonce, pt, nil)) {
		t.Error("the same key, nonce and plaintext produced different ciphertexts")
	}
}

// TestDifferentKeysSameNonce covers DEK rotation: the same token re-encrypted
// under a new DEK version is a different (key, nonce) pair, which is what makes
// rotation safe under a cipher that does not tolerate nonce reuse.
func TestDifferentKeysSameNonce(t *testing.T) {
	v1, err := New(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	v2, err := New(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0}
	pt := []byte("packed-pan-bytes-here-0123")

	c1 := v1.Seal(nil, nonce, pt, nil)
	c2 := v2.Seal(nil, nonce, pt, nil)
	if bytes.Equal(c1, c2) {
		t.Error("two DEK versions produced the same ciphertext for one token")
	}
	if _, err := v2.Open(nil, nonce, c1, nil); err == nil {
		t.Error("a row written under v1 decrypted under v2")
	}
}
