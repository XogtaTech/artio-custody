package main

import (
	"crypto/hpke"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// The tool sends only a hybrid MLKEM768-X25519 key. A 32-byte classical X25519
// key, the format before the post-quantum change, is refused before any request.
func TestRecipientKeyMustBeHybrid(t *testing.T) {
	priv, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	got, err := loadRecipientHex(write("raw.pub", pub))
	if err != nil || got != hex.EncodeToString(pub) {
		t.Fatalf("raw hybrid key: got %q, %v", got, err)
	}
	got, err = loadRecipientHex(write("hex.pub", []byte(hex.EncodeToString(pub)+"\n")))
	if err != nil || got != hex.EncodeToString(pub) {
		t.Fatalf("hex hybrid key: got %q, %v", got, err)
	}
	if _, err := loadRecipientHex(write("x25519.pub", make([]byte, 32))); err == nil {
		t.Fatal("a 32-byte X25519 key was accepted")
	}
}
