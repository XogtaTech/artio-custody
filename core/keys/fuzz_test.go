package keys

import (
	"strings"
	"testing"
)

// FuzzKVResponse feeds arbitrary bytes to what reads a key from Vault's answer. It is refused, or it is a whole key; and
// no error has the key in it.
func FuzzKVResponse(f *testing.F) {
	hex := strings.Repeat("0f", Size)
	f.Add([]byte(`{"data":{"data":{"key":"` + hex + `"},"metadata":{"version":3}}}`))
	f.Add([]byte(`{"data":{"data":{"key":"` + hex[2:] + `"},"metadata":{"version":3}}}`))
	f.Add([]byte(`{"data":{"data":{"key":"` + hex[2:] + `zz"}}}`))
	f.Add([]byte(`{"data":{"data":{"key":7},"metadata":{"destroyed":true}}}`))
	f.Add([]byte(`{"data":{"data":{"key":null}}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		secret := strings.Contains(string(b), hex[:16])
		_, key, err := parseKVResponse(b, PurposeDEK)
		if err == nil && len(key) != Size {
			t.Fatalf("a key of %d bytes", len(key))
		}
		if err != nil && (key != nil || secret && strings.Contains(err.Error(), hex[:16])) {
			t.Fatalf("refused, with the key: %v", err)
		}
	})
}
