// Command envtool is a test helper for the bulk-export envelope.
//
// It generates an MLKEM768-X25519 recipient keypair and opens a sealed export with the
// private key, so an end-to-end test can prove that what the export wrote is
// exactly what the recipient — and only the recipient — can read back. It lives
// in core because it needs only core/envelope and the standard library; it is
// not part of any service and never touches Vault or a real key.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/xogtatech/artio-custody/core/envelope"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "envtool:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		keygen  = flag.Bool("keygen", false, "generate an MLKEM768-X25519 keypair")
		pubOut  = flag.String("pub", "", "public key output/input (1,216 raw bytes)")
		privOut = flag.String("priv", "", "private key output/input (32 raw bytes, the seed)")
		open    = flag.String("open", "", "open this sealed export with -priv and print its rows as JSON")
	)
	flag.Parse()

	switch {
	case *keygen:
		return doKeygen(*pubOut, *privOut)
	case *open != "":
		return doOpen(*open, *privOut)
	default:
		return fmt.Errorf("need -keygen or -open")
	}
}

func doKeygen(pubPath, privPath string) error {
	if pubPath == "" || privPath == "" {
		return fmt.Errorf("keygen needs -pub and -priv")
	}
	priv, err := envelope.GenerateKey()
	if err != nil {
		return err
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, priv.PublicKey().Bytes(), 0o600); err != nil {
		return err
	}
	return os.WriteFile(privPath, privBytes, 0o600)
}

func doOpen(sealedPath, privPath string) error {
	if privPath == "" {
		return fmt.Errorf("open needs -priv")
	}
	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		return err
	}
	priv, err := envelope.ParsePrivateKey(privBytes)
	if err != nil {
		return fmt.Errorf("bad private key: %w", err)
	}
	f, err := os.Open(sealedPath)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(os.Stdout)
	_, err = envelope.Open(f, priv, func(row []byte) error {
		// Each row is "token,pan" — see vaultsvc/export.go.
		tok, pan, _ := strings.Cut(string(row), ",")
		return enc.Encode(map[string]string{"token": tok, "pan": pan})
	})
	return err
}
