package pan

import (
	"bytes"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- test-only: random digits for generated test PANs, no security use
	"testing"
)

// Publicly documented scheme test card numbers, plus two constructed values to
// cover the ends of the length range that no scheme publishes. None is issued
// to a cardholder.
var validPANs = [][]byte{
	[]byte("400000000002"),        // constructed, 12 — MinLen
	[]byte("30569309025904"),      // Diners, 14
	[]byte("378282246310005"),     // Amex, 15
	[]byte("371449635398431"),     // Amex, 15
	[]byte("4111111111111111"),    // Visa, 16
	[]byte("4012888888881881"),    // Visa, 16
	[]byte("5555555555554444"),    // Mastercard, 16
	[]byte("6011111111111117"),    // Discover, 16
	[]byte("3530111333300000"),    // JCB, 16
	[]byte("4111111111111111110"), // constructed, 19 — MaxLen
}

// Every fixture must pass Luhn, including the two constructed ones. A fixture
// that quietly fails Luhn would make the rejection tests below vacuous.
func TestFixturesAreValid(t *testing.T) {
	for _, p := range validPANs {
		if err := Validate(p); err != nil {
			t.Errorf("Validate(%q, %d digits) = %v, want nil", p, len(p), err)
		}
	}
}

func TestValidateRejects(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"empty", []byte(""), ErrLength},
		{"too short", []byte("41111111111"), ErrLength},         // 11
		{"too long", []byte("41111111111111111111"), ErrLength}, // 20
		{"letter", []byte("41111111111111a1"), ErrNonDigit},
		{"space", []byte("4111 1111 1111 111"), ErrNonDigit},
		{"unicode digit", []byte("411111111111111٣"), ErrNonDigit},
		{"bad check digit", []byte("4111111111111112"), ErrLuhn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Validate(tc.in); got != tc.want {
				t.Errorf("Validate = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPackUnpackRoundTrip(t *testing.T) {
	var packed [PackedLen]byte
	buf := make([]byte, 0, MaxLen)

	for n := MinLen; n <= MaxLen; n++ {
		for trial := 0; trial < 200; trial++ {
			in := randomDigits(n)

			if err := Pack(&packed, in); err != nil {
				t.Fatalf("Pack(%d digits) = %v", n, err)
			}

			buf = buf[:0]
			out, err := Unpack(buf, &packed)
			if err != nil {
				t.Fatalf("Unpack(%d digits) = %v", n, err)
			}
			if !bytes.Equal(in, out) {
				t.Fatalf("round trip: got %q, want %q", out, in)
			}
		}
	}
}

// The ciphertext must not reveal how many digits the PAN has, which is only
// true if the packed plaintext is the same size for every length.
func TestPackedSizeIsConstant(t *testing.T) {
	var packed [PackedLen]byte
	for n := MinLen; n <= MaxLen; n++ {
		if err := Pack(&packed, randomDigits(n)); err != nil {
			t.Fatalf("Pack(%d digits) = %v", n, err)
		}
		if len(packed) != PackedLen {
			t.Fatalf("packed length %d, want %d", len(packed), PackedLen)
		}
	}
}

func TestPackRejectsInvalid(t *testing.T) {
	var packed [PackedLen]byte
	if err := Pack(&packed, []byte("411")); err != ErrLength {
		t.Errorf("Pack(short) = %v, want %v", err, ErrLength)
	}
	if err := Pack(&packed, []byte("41111111111111x1")); err != ErrNonDigit {
		t.Errorf("Pack(non-digit) = %v, want %v", err, ErrNonDigit)
	}
}

func TestUnpackRejectsCorrupt(t *testing.T) {
	var packed [PackedLen]byte
	if err := Pack(&packed, []byte("4111111111111111")); err != nil {
		t.Fatal(err)
	}

	t.Run("length nibble out of range", func(t *testing.T) {
		bad := packed
		bad[0] = 0x80 | bad[0]&0x0F // length - MinLen = 8, so 20 digits
		if _, err := Unpack(nil, &bad); err != ErrPacked {
			t.Errorf("Unpack = %v, want %v", err, ErrPacked)
		}
	})

	t.Run("data in the padding tail", func(t *testing.T) {
		bad := packed
		bad[PackedLen-1] = 0x37 // 16-digit PAN leaves this fully padded
		if _, err := Unpack(nil, &bad); err != ErrPacked {
			t.Errorf("Unpack = %v, want %v", err, ErrPacked)
		}
	})

	t.Run("padding nibble inside the digits", func(t *testing.T) {
		bad := packed
		bad[2] = 0xF0 | bad[2]&0x0F
		if _, err := Unpack(nil, &bad); err != ErrPacked {
			t.Errorf("Unpack = %v, want %v", err, ErrPacked)
		}
	})
}

// A failed Unpack must not leave partial digits in the caller's buffer, or a
// reused per-worker buffer carries fragments of one PAN into the next row.
func TestUnpackLeavesBufferUnchangedOnError(t *testing.T) {
	var packed [PackedLen]byte
	if err := Pack(&packed, []byte("4111111111111111")); err != nil {
		t.Fatal(err)
	}
	packed[3] = 0xFF // padding nibble inside the digits

	prefix := []byte("keep me")
	out, err := Unpack(prefix, &packed)
	if err != ErrPacked {
		t.Fatalf("Unpack = %v, want %v", err, ErrPacked)
	}
	if !bytes.Equal(out, []byte("keep me")) {
		t.Errorf("buffer = %q, want %q", out, "keep me")
	}
}

func TestLast4(t *testing.T) {
	got, err := Last4([]byte("4111111111111111"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got[:]) != "1111" {
		t.Errorf("Last4 = %q, want %q", got, "1111")
	}
	if _, err := Last4([]byte("411")); err != ErrLength {
		t.Errorf("Last4(short) = %v, want %v", err, ErrLength)
	}
}

func TestBIN(t *testing.T) {
	got, err := BIN([]byte("4111111111111111"), 6)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "411111" {
		t.Errorf("BIN = %q, want %q", got, "411111")
	}
	// A BIN that would swallow the last four digits reconstitutes the PAN.
	if _, err := BIN([]byte("30569309025904"), 11); err != ErrLength {
		t.Errorf("BIN(overlong) = %v, want %v", err, ErrLength)
	}
}

func TestZero(t *testing.T) {
	b := []byte("4111111111111111")
	Zero(b)
	for i, c := range b {
		if c != 0 {
			t.Fatalf("byte %d = %d, want 0", i, c)
		}
	}
}

func randomDigits(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('0' + rand.IntN(10))
	}
	return b
}

func BenchmarkPack(b *testing.B) {
	var packed [PackedLen]byte
	in := []byte("4111111111111111")
	b.ReportAllocs()
	for b.Loop() {
		if err := Pack(&packed, in); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValidate(b *testing.B) {
	in := []byte("4111111111111111")
	b.ReportAllocs()
	for b.Loop() {
		if err := Validate(in); err != nil {
			b.Fatal(err)
		}
	}
}
