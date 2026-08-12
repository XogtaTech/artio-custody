package fpe

import (
	"bytes"
	"encoding/hex"
	"math/rand"
	"testing"
)

// The known-answer vectors below are the decimal (radix 10) samples published
// with NIST SP 800-38G, covering all three AES key sizes with and without a
// tweak. Decimal is also the radix every column this platform tokenizes
// actually uses — PAN digits, SIN, phone, account numbers — so these are the
// cases that matter rather than a convenient subset.
//
// The radix-26 samples from the same document are deliberately absent: their
// published form renders numerals as characters under an alphabet the document
// defines separately, and transcribing them from memory rather than from the
// source is exactly how a wrong "known answer" gets enshrined in a test. Add
// them from the official sample file, not from a blog post.
var nistVectors = []struct {
	name  string
	key   string
	tweak string
	pt    string
	ct    string
}{
	{
		name: "AES-128 no tweak",
		key:  "2B7E151628AED2A6ABF7158809CF4F3C",
		pt:   "0123456789",
		ct:   "2433477484",
	},
	{
		name:  "AES-128 with tweak",
		key:   "2B7E151628AED2A6ABF7158809CF4F3C",
		tweak: "39383736353433323130",
		pt:    "0123456789",
		ct:    "6124200773",
	},
	{
		name: "AES-192 no tweak",
		key:  "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F",
		pt:   "0123456789",
		ct:   "2830668132",
	},
	{
		name:  "AES-192 with tweak",
		key:   "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F",
		tweak: "39383736353433323130",
		pt:    "0123456789",
		ct:    "2496655549",
	},
	{
		name: "AES-256 no tweak",
		key:  "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94",
		pt:   "0123456789",
		ct:   "6657667009",
	},
	{
		name:  "AES-256 with tweak",
		key:   "2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94",
		tweak: "39383736353433323130",
		pt:    "0123456789",
		ct:    "1001623463",
	},
}

func digits(t *testing.T, s string) []uint16 {
	t.Helper()
	out := make([]uint16, len(s))
	for i, r := range s {
		if r < '0' || r > '9' {
			t.Fatalf("not a decimal string: %q", s)
		}
		out[i] = uint16(r - '0')
	}
	return out
}

func render(x []uint16) string {
	b := make([]byte, len(x))
	for i, d := range x {
		b[i] = byte('0' + d)
	}
	return string(b)
}

func TestNISTVectors(t *testing.T) {
	for _, v := range nistVectors {
		t.Run(v.name, func(t *testing.T) {
			key, err := hex.DecodeString(v.key)
			if err != nil {
				t.Fatalf("bad key hex: %v", err)
			}
			tweak, err := hex.DecodeString(v.tweak)
			if err != nil {
				t.Fatalf("bad tweak hex: %v", err)
			}

			f, err := New(key, 10)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			got, err := f.Encrypt(tweak, digits(t, v.pt))
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			if render(got) != v.ct {
				t.Errorf("Encrypt = %s, want %s", render(got), v.ct)
			}

			back, err := f.Decrypt(tweak, digits(t, v.ct))
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if render(back) != v.pt {
				t.Errorf("Decrypt = %s, want %s", render(back), v.pt)
			}
		})
	}
}

// TestRoundTrip covers lengths and radices the published vectors do not,
// including the 16-digit PAN and 9-digit SIN shapes this platform will actually
// see. A round trip cannot prove the cipher matches the standard — only the
// vectors above do that — but it does catch the asymmetries between the encrypt
// and decrypt paths, which is where an FF1 implementation usually goes wrong.
func TestRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x2b}, 32)
	rng := rand.New(rand.NewSource(1))

	// 65536 is the upper bound SP 800-38G permits and the one that catches a
	// radix stored too narrowly: it does not fit in uint16, so a uint16 field
	// wraps it to zero and the [radix]^3 bytes of P go silently wrong.
	for _, radix := range []int{2, 10, 16, 26, 62, 256, 65536} {
		for _, n := range []int{6, 9, 10, 16, 19, 32, 64} {
			f, err := New(key, radix)
			if err != nil {
				t.Fatalf("New(radix=%d): %v", radix, err)
			}

			x := make([]uint16, n)
			for i := range x {
				x[i] = uint16(rng.Intn(radix))
			}

			tweak := make([]byte, rng.Intn(24))
			rng.Read(tweak)

			ct, err := f.Encrypt(tweak, x)
			if err != nil {
				// Short inputs at small radices fall under MinDomain; that is
				// the guard doing its job, not a failure.
				if err == ErrDomain || errorsIsDomain(err) {
					continue
				}
				t.Fatalf("radix=%d n=%d Encrypt: %v", radix, n, err)
			}
			if len(ct) != n {
				t.Fatalf("radix=%d n=%d: length changed to %d", radix, n, len(ct))
			}
			for _, d := range ct {
				if int(d) >= radix {
					t.Fatalf("radix=%d: ciphertext numeral %d out of range", radix, d)
				}
			}

			back, err := f.Decrypt(tweak, ct)
			if err != nil {
				t.Fatalf("radix=%d n=%d Decrypt: %v", radix, n, err)
			}
			if !equal(back, x) {
				t.Errorf("radix=%d n=%d: round trip mismatch\n got %v\nwant %v", radix, n, back, x)
			}
		}
	}
}

// TestTweakSeparation is the property the contract's tweak_scope setting rests
// on: the same value under different tweaks must encipher differently, or
// cross-dataset linkage stops being an opt-in and becomes unavoidable.
func TestTweakSeparation(t *testing.T) {
	f, err := New(bytes.Repeat([]byte{7}, 16), 10)
	if err != nil {
		t.Fatal(err)
	}
	pan := digits(t, "4111111111111111")

	a, err := f.Encrypt([]byte("dataset-a"), pan)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.Encrypt([]byte("dataset-b"), pan)
	if err != nil {
		t.Fatal(err)
	}
	if equal(a, b) {
		t.Error("different tweaks produced the same ciphertext; tweak scoping is not effective")
	}

	// And the same tweak must be deterministic, which is what preserves joins.
	again, err := f.Encrypt([]byte("dataset-a"), pan)
	if err != nil {
		t.Fatal(err)
	}
	if !equal(a, again) {
		t.Error("same tweak produced different ciphertexts; determinism is broken")
	}
}

func TestDomainGuard(t *testing.T) {
	f, err := New(bytes.Repeat([]byte{7}, 16), 10)
	if err != nil {
		t.Fatal(err)
	}

	// 10^5 < 1,000,000: rejected. 10^6 is exactly the floor: accepted.
	if _, err := f.Encrypt(nil, digits(t, "12345")); err == nil {
		t.Error("5 decimal digits should be below MinDomain but was accepted")
	}
	if _, err := f.Encrypt(nil, digits(t, "123456")); err != nil {
		t.Errorf("6 decimal digits sits exactly on MinDomain and should be accepted: %v", err)
	}
}

func TestNumeralRange(t *testing.T) {
	f, err := New(bytes.Repeat([]byte{7}, 16), 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Encrypt(nil, []uint16{1, 2, 3, 4, 5, 99}); err == nil {
		t.Error("numeral >= radix should be rejected")
	}
}

func TestKeySize(t *testing.T) {
	for _, n := range []int{0, 8, 15, 17, 31, 33} {
		if _, err := New(make([]byte, n), 10); err != ErrKeySize {
			t.Errorf("New with %d-byte key: got %v, want ErrKeySize", n, err)
		}
	}
	for _, n := range []int{16, 24, 32} {
		if _, err := New(make([]byte, n), 10); err != nil {
			t.Errorf("New with %d-byte key: %v", n, err)
		}
	}
}

func TestRadixRange(t *testing.T) {
	key := make([]byte, 16)
	for _, r := range []int{-1, 0, 1, 65537} {
		if _, err := New(key, r); err != ErrRadix {
			t.Errorf("New(radix=%d): got %v, want ErrRadix", r, err)
		}
	}
}

func equal(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func errorsIsDomain(err error) bool {
	return err != nil && bytes.Contains([]byte(err.Error()), []byte("domain too small"))
}

func BenchmarkEncryptPAN(b *testing.B) {
	f, _ := New(bytes.Repeat([]byte{7}, 32), 10)
	pan := []uint16{4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	tweak := []byte("bench")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := f.Encrypt(tweak, pan); err != nil {
			b.Fatal(err)
		}
	}
}
