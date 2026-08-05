package gcmsiv

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The vectors in testdata/aes_gcm_siv_test.json are Project Wycheproof's
// AES-GCM-SIV suite, vendored from github.com/c2sp/wycheproof (Apache 2.0, see
// testdata/LICENSE-wycheproof). They include the RFC 8452 Appendix C known
// answers plus Wycheproof's own edge cases — modified tags, wrong-size inputs,
// counter overflow, and the special values that break naive POLYVAL
// implementations.
//
// They are vendored rather than imported so that core has no non-stdlib
// dependency of any kind, test or otherwise.
type wycheproofSuite struct {
	Algorithm  string `json:"algorithm"`
	TestGroups []struct {
		IVSize  int `json:"ivSize"`
		KeySize int `json:"keySize"`
		TagSize int `json:"tagSize"`
		Tests   []struct {
			TCID    int      `json:"tcId"`
			Comment string   `json:"comment"`
			Flags   []string `json:"flags"`
			Key     string   `json:"key"`
			IV      string   `json:"iv"`
			AAD     string   `json:"aad"`
			Msg     string   `json:"msg"`
			CT      string   `json:"ct"`
			Tag     string   `json:"tag"`
			Result  string   `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func loadSuite(t *testing.T) wycheproofSuite {
	t.Helper()
	raw, err := os.ReadFile("testdata/aes_gcm_siv_test.json")
	if err != nil {
		t.Fatalf("reading vectors: %v", err)
	}
	var suite wycheproofSuite
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatalf("parsing vectors: %v", err)
	}
	if suite.Algorithm != "AES-GCM-SIV" {
		t.Fatalf("vector file is for %q, want AES-GCM-SIV", suite.Algorithm)
	}
	return suite
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func TestWycheproofVectors(t *testing.T) {
	suite := loadSuite(t)

	var valid, invalid int
	for _, g := range suite.TestGroups {
		if g.IVSize != NonceSize*8 || g.TagSize != TagSize*8 {
			t.Fatalf("group has ivSize %d tagSize %d, want %d and %d",
				g.IVSize, g.TagSize, NonceSize*8, TagSize*8)
		}

		for _, tc := range g.Tests {
			key := mustHex(t, tc.Key)
			iv := mustHex(t, tc.IV)
			aad := mustHex(t, tc.AAD)
			msg := mustHex(t, tc.Msg)
			want := append(mustHex(t, tc.CT), mustHex(t, tc.Tag)...)

			aead, err := New(key)
			if err != nil {
				t.Errorf("tcId %d: New: %v", tc.TCID, err)
				continue
			}

			switch tc.Result {
			case "valid":
				valid++

				got := aead.Seal(nil, iv, msg, aad)
				if !bytes.Equal(got, want) {
					t.Errorf("tcId %d (%s): Seal = %x, want %x", tc.TCID, tc.Comment, got, want)
				}

				pt, err := aead.Open(nil, iv, want, aad)
				if err != nil {
					t.Errorf("tcId %d (%s): Open: %v", tc.TCID, tc.Comment, err)
				} else if !bytes.Equal(pt, msg) {
					t.Errorf("tcId %d (%s): Open = %x, want %x", tc.TCID, tc.Comment, pt, msg)
				}

			case "invalid":
				invalid++

				// Wycheproof's invalid cases are decryption failures, so only
				// Open is meaningful. A few carry a malformed IV length, which
				// this implementation treats as a caller bug and panics on;
				// skip those rather than weaken the contract to accommodate a
				// negative test.
				if len(iv) != NonceSize {
					continue
				}
				if _, err := aead.Open(nil, iv, want, aad); err == nil {
					t.Errorf("tcId %d (%s): Open accepted an invalid ciphertext", tc.TCID, tc.Comment)
				}

			default:
				t.Fatalf("tcId %d: unhandled result %q", tc.TCID, tc.Result)
			}
		}
	}

	t.Logf("verified %d valid and %d invalid vectors", valid, invalid)
	if valid < 100 || invalid < 50 {
		t.Fatalf("vector file looks truncated: %d valid, %d invalid", valid, invalid)
	}
}

// The RFC 8452 Appendix C known answer for the empty message, asserted directly
// so that a corrupted or swapped vector file cannot make the suite above pass
// vacuously.
func TestRFC8452EmptyMessage(t *testing.T) {
	key := mustHex(t, "01000000000000000000000000000000")
	nonce := mustHex(t, "030000000000000000000000")
	want := mustHex(t, "dc20e2d83f25705bb49e439eca56de25")

	aead, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	if got := aead.Seal(nil, nonce, nil, nil); !bytes.Equal(got, want) {
		t.Errorf("Seal = %x, want %x", got, want)
	}
}

func TestRoundTripAllPlaintextSizes(t *testing.T) {
	for _, keySize := range []int{16, 32} {
		key := make([]byte, keySize)
		rand.Read(key)
		aead, err := New(key)
		if err != nil {
			t.Fatal(err)
		}

		for n := 0; n <= 64; n++ {
			msg := make([]byte, n)
			rand.Read(msg)
			nonce := make([]byte, NonceSize)
			rand.Read(nonce)
			aad := make([]byte, n%17)
			rand.Read(aad)

			ct := aead.Seal(nil, nonce, msg, aad)
			if len(ct) != n+TagSize {
				t.Fatalf("keySize %d n %d: ciphertext len %d, want %d", keySize, n, len(ct), n+TagSize)
			}

			pt, err := aead.Open(nil, nonce, ct, aad)
			if err != nil {
				t.Fatalf("keySize %d n %d: Open: %v", keySize, n, err)
			}
			if !bytes.Equal(pt, msg) {
				t.Fatalf("keySize %d n %d: round trip mismatch", keySize, n)
			}
		}
	}
}

// Determinism is what makes nonce=token workable: re-encrypting the same PAN
// under the same token must reproduce the stored ciphertext byte for byte, or
// rotation verification and idempotent retry both break.
func TestSealIsDeterministic(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, err := New(key)
	if err != nil {
		t.Fatal(err)
	}

	nonce := mustHex(t, "0102030405060708090a0b0c")
	msg := []byte("packed pan bytes")

	first := aead.Seal(nil, nonce, msg, nil)
	for i := 0; i < 10; i++ {
		if got := aead.Seal(nil, nonce, msg, nil); !bytes.Equal(got, first) {
			t.Fatalf("iteration %d differs: %x vs %x", i, got, first)
		}
	}
}

// Section 3 of the design: the nonce is the token, and shuffling rows must
// produce decrypt failures rather than silently returning another card's PAN.
func TestWrongNonceFails(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, err := New(key)
	if err != nil {
		t.Fatal(err)
	}

	nonce := mustHex(t, "0102030405060708090a0b0c")
	other := mustHex(t, "0102030405060708090a0b0d")
	ct := aead.Seal(nil, nonce, []byte("4111111111111111"), nil)

	if _, err := aead.Open(nil, other, ct, nil); err != ErrOpen {
		t.Errorf("Open with wrong nonce = %v, want %v", err, ErrOpen)
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, NonceSize)
	rand.Read(nonce)
	msg := []byte("packed pan")
	ct := aead.Seal(nil, nonce, msg, nil)

	for i := range ct {
		for _, bit := range []byte{0x01, 0x80} {
			bad := bytes.Clone(ct)
			bad[i] ^= bit
			if _, err := aead.Open(nil, nonce, bad, nil); err != ErrOpen {
				t.Fatalf("byte %d bit %#x: Open = %v, want %v", i, bit, err, ErrOpen)
			}
		}
	}
}

// A failed Open must not leave plaintext in the caller's buffer. In bulk
// detokenization the buffer is reused across rows, so leftover bytes from a
// failed authentication would be emitted with the next row.
func TestOpenZeroesBufferOnFailure(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, NonceSize)
	rand.Read(nonce)
	msg := []byte("4111111111111111")
	ct := aead.Seal(nil, nonce, msg, nil)
	ct[0] ^= 0xff

	buf := make([]byte, 0, 128)
	if _, err := aead.Open(buf, nonce, ct, nil); err != ErrOpen {
		t.Fatalf("Open = %v, want %v", err, ErrOpen)
	}

	// Open appended into buf's spare capacity, then zeroed it on failure.
	spare := buf[:cap(buf)]
	if !bytes.Equal(spare[:len(msg)], make([]byte, len(msg))) {
		t.Errorf("buffer retains decrypted bytes: %x", spare[:len(msg)])
	}
}

func TestAdditionalDataIsAuthenticated(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, NonceSize)
	rand.Read(nonce)
	ct := aead.Seal(nil, nonce, []byte("pan"), []byte("context"))

	if _, err := aead.Open(nil, nonce, ct, []byte("contexu")); err != ErrOpen {
		t.Errorf("Open with wrong AAD = %v, want %v", err, ErrOpen)
	}
	if _, err := aead.Open(nil, nonce, ct, nil); err != ErrOpen {
		t.Errorf("Open with missing AAD = %v, want %v", err, ErrOpen)
	}
}

func TestNewRejectsBadKeySizes(t *testing.T) {
	for _, n := range []int{0, 1, 15, 17, 24, 31, 33, 64} {
		if _, err := New(make([]byte, n)); err == nil {
			t.Errorf("New(%d-byte key) succeeded, want error", n)
		}
	}
}

func TestSealPanicsOnBadNonce(t *testing.T) {
	aead, err := New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Error("Seal with an 11-byte nonce did not panic")
		}
	}()
	aead.Seal(nil, make([]byte, 11), []byte("x"), nil)
}

func TestShortCiphertextIsRejected(t *testing.T) {
	aead, err := New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, NonceSize)
	for n := 0; n < TagSize; n++ {
		if _, err := aead.Open(nil, nonce, make([]byte, n), nil); err != ErrOpen {
			t.Errorf("Open(%d-byte ciphertext) = %v, want %v", n, err, ErrOpen)
		}
	}
}

// Seal and Open share one AEAD across a worker pool in the batch paths, so the
// receiver must carry no per-call state. Run with -race.
func TestConcurrentUse(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, err := New(key)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 16
	done := make(chan error, workers)
	for w := 0; w < workers; w++ {
		go func(w int) {
			nonce := make([]byte, NonceSize)
			nonce[0] = byte(w)
			msg := []byte{byte(w), 1, 2, 3, 4, 5, 6, 7, 8, 9}
			for i := 0; i < 500; i++ {
				ct := aead.Seal(nil, nonce, msg, nil)
				pt, err := aead.Open(nil, nonce, ct, nil)
				if err != nil {
					done <- err
					return
				}
				if !bytes.Equal(pt, msg) {
					done <- ErrOpen
					return
				}
			}
			done <- nil
		}(w)
	}
	for w := 0; w < workers; w++ {
		if err := <-done; err != nil {
			t.Fatalf("worker failed: %v", err)
		}
	}
}

// The vault path encrypts a fixed 10-byte packed PAN with a 12-byte nonce
// derived from the token. This is the exact shape the throughput budget in
// section 11 is written against.
func BenchmarkSealPackedPAN(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, err := New(key)
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, NonceSize)
	msg := make([]byte, 10)
	dst := make([]byte, 0, 64)

	b.ReportAllocs()
	for b.Loop() {
		dst = aead.Seal(dst[:0], nonce, msg, nil)
	}
}

func BenchmarkOpenPackedPAN(b *testing.B) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, err := New(key)
	if err != nil {
		b.Fatal(err)
	}
	nonce := make([]byte, NonceSize)
	ct := aead.Seal(nil, nonce, make([]byte, 10), nil)
	dst := make([]byte, 0, 64)

	b.ReportAllocs()
	for b.Loop() {
		var err error
		dst, err = aead.Open(dst[:0], nonce, ct, nil)
		if err != nil {
			b.Fatal(err)
		}
	}
}
