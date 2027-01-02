package token

import (
	"strings"
	"testing"
)

// FuzzParse feeds arbitrary text to what reads a token from a file or a request. It is refused, or it is that token.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"00000000000000ff", "0000000000000000", "ABCDEFabcdef0123", "", "0x00000000000001", "00000000000000f"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		tok, err := Parse(s)
		if err != nil {
			if !tok.IsZero() {
				t.Fatalf("%q is refused, and comes back as %v", s, tok)
			}
			return
		}
		if tok.IsZero() || tok.String() != strings.ToLower(s) {
			t.Fatalf("%q is read as %v", s, tok)
		}
	})
}
