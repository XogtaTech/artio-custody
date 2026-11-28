package token

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/xogtatech/artio-custody/core/gcmsiv"
)

func TestGenerateIsNeverZero(t *testing.T) {
	for i := 0; i < 10000; i++ {
		tok, err := Generate()
		if err != nil {
			t.Fatal(err)
		}
		if tok.IsZero() {
			t.Fatal("Generate returned the reserved zero token")
		}
	}
}

func TestGenerateIsDistinct(t *testing.T) {
	const n = 100000
	seen := make(map[Token]struct{}, n)
	for i := 0; i < n; i++ {
		tok, err := Generate()
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := seen[tok]; dup {
			t.Fatalf("Generate repeated %v after %d draws", tok, i)
		}
		seen[tok] = struct{}{}
	}
}

// A duplicate reaching Postgres aborts a batch mid-flight. Resolving it here
// costs a map and nothing else.
func TestGenerateBatchIsDistinctAndNonZero(t *testing.T) {
	const n = 200000
	batch := make([]Token, n)
	if err := GenerateBatch(batch); err != nil {
		t.Fatal(err)
	}

	seen := make(map[Token]struct{}, n)
	for i, tok := range batch {
		if tok.IsZero() {
			t.Fatalf("batch[%d] is the reserved zero token", i)
		}
		if _, dup := seen[tok]; dup {
			t.Fatalf("batch[%d] duplicates an earlier token", i)
		}
		seen[tok] = struct{}{}
	}
}

func TestGenerateBatchEmpty(t *testing.T) {
	if err := GenerateBatch(nil); err != nil {
		t.Errorf("GenerateBatch(nil) = %v, want nil", err)
	}
}

// Section 3: the nonce is the token, so distinct tokens must give distinct
// nonces. Nothing else about the padding matters.
func TestNonceIsInjective(t *testing.T) {
	const n = 50000
	batch := make([]Token, n)
	if err := GenerateBatch(batch); err != nil {
		t.Fatal(err)
	}

	seen := make(map[[gcmsiv.NonceSize]byte]Token, n)
	for _, tok := range batch {
		nonce := tok.Nonce()
		if prev, dup := seen[nonce]; dup {
			t.Fatalf("tokens %v and %v share nonce %x", prev, tok, nonce)
		}
		seen[nonce] = tok
	}
}

func TestNonceIsDeterministic(t *testing.T) {
	tok, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	first := tok.Nonce()
	for i := 0; i < 100; i++ {
		if tok.Nonce() != first {
			t.Fatal("Nonce is not deterministic")
		}
	}
}

func TestNonceLength(t *testing.T) {
	tok, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	n := tok.Nonce()
	if len(n) != gcmsiv.NonceSize {
		t.Errorf("nonce is %d bytes, want %d", len(n), gcmsiv.NonceSize)
	}
	// The token occupies the leading bytes; the rest is constant padding.
	for i := 0; i < Len; i++ {
		if n[i] != tok[i] {
			t.Errorf("nonce byte %d = %d, want %d", i, n[i], tok[i])
		}
	}
	for i := Len; i < gcmsiv.NonceSize; i++ {
		if n[i] != 0 {
			t.Errorf("nonce padding byte %d = %d, want 0", i, n[i])
		}
	}
}

func TestParseRoundTrip(t *testing.T) {
	for i := 0; i < 1000; i++ {
		tok, err := Generate()
		if err != nil {
			t.Fatal(err)
		}
		got, err := Parse(tok.String())
		if err != nil {
			t.Fatalf("Parse(%q): %v", tok.String(), err)
		}
		if got != tok {
			t.Fatalf("round trip: %v != %v", got, tok)
		}
	}
}

func TestParseRejects(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"too short", "0102030405060"},
		{"too long", "0102030405060708090a"},
		{"non-hex", "010203040506070g"},
		{"reserved zero", "0000000000000000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.in)
			if err == nil {
				t.Fatalf("Parse(%q) succeeded, want an error", tc.in)
			}
			// Every rejection must carry ErrInvalid so a handler can map it to a
			// 400 rather than a 500. An internal pentest found malformed tokens
			// surfacing as server errors precisely because this sentinel was
			// missing.
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("Parse(%q) error %v is not ErrInvalid", tc.in, err)
			}
		})
	}
}

func TestCompareOrdersBytewise(t *testing.T) {
	a := Token{0, 0, 0, 0, 0, 0, 0, 1}
	b := Token{0, 0, 0, 0, 0, 0, 0, 2}
	c := Token{1}

	if a.Compare(b) >= 0 {
		t.Error("a should sort before b")
	}
	if b.Compare(c) >= 0 {
		t.Error("b should sort before c")
	}
	if a.Compare(a) != 0 {
		t.Error("a should equal itself")
	}
}

// Uint64 backs the token-range splitting that bulk detokenize workers use, so
// its ordering must match Compare.
func TestUint64MatchesCompare(t *testing.T) {
	batch := make([]Token, 1000)
	if err := GenerateBatch(batch); err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(batch); i++ {
		a, b := batch[i], batch[i+1]
		byCompare := a.Compare(b) < 0
		byUint := a.Uint64() < b.Uint64()
		if byCompare != byUint {
			t.Fatalf("%v vs %v: Compare says %v, Uint64 says %v", a, b, byCompare, byUint)
		}
	}
}

func BenchmarkGenerate(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Generate(); err != nil {
			b.Fatal(err)
		}
	}
}

// One crypto/rand call per batch rather than per token. This is the comparison
// that justifies the extra code in GenerateBatch.
func BenchmarkGenerateBatch(b *testing.B) {
	batch := make([]Token, 10000)
	b.ReportAllocs()
	for b.Loop() {
		if err := GenerateBatch(batch); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(batch)), "ns/token")
}

// Without MarshalText a Token reaches JSON as its underlying [8]byte and
// encodes as an array of numbers — valid, unreadable, and a different shape
// from every other place a token appears. The vault service's attributes
// response shipped exactly that bug before this existed.
func TestJSONIsHex(t *testing.T) {
	tok, err := Parse("a1b2c3d4e5f60718")
	if err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(tok)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `"a1b2c3d4e5f60718"` {
		t.Errorf("Marshal = %s, want a hex string", raw)
	}

	var back Token
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back != tok {
		t.Errorf("round trip gave %v, want %v", back, tok)
	}
}

// A token nested in a struct must encode the same way.
func TestJSONInStruct(t *testing.T) {
	type payload struct {
		Token Token  `json:"token"`
		Last4 string `json:"last4"`
	}
	tok, err := Parse("1122334455667788")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(payload{Token: tok, Last4: "1111"})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"token":"1122334455667788","last4":"1111"}`
	if string(raw) != want {
		t.Errorf("Marshal = %s, want %s", raw, want)
	}
}

// The reserved zero token must not survive a round trip through JSON either.
func TestJSONRejectsZeroToken(t *testing.T) {
	var tok Token
	if err := json.Unmarshal([]byte(`"0000000000000000"`), &tok); err == nil {
		t.Error("Unmarshal accepted the reserved zero token")
	}
	if err := json.Unmarshal([]byte(`"nothex"`), &tok); err == nil {
		t.Error("Unmarshal accepted a non-hex token")
	}
}
