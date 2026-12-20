// Command envtool is the recipient's tool for a sealed bulk export.
//
// A sealed export (vaultsvc's POST /v1/export, or the gateway's
// POST /v1/reveal/export under a workload identity and a grant) is HPKE-sealed
// to a recipient's MLKEM768-X25519 public key. The recipient keeps the private
// key; nothing in the platform holds it. envtool makes the key pair and opens
// the artifact:
//
//	envtool -keygen -pub recipient.pub -priv recipient.key
//	envtool -open export.sealed -priv recipient.key > rows.ndjson 2> manifest.json
//
// -keygen writes the public key (1,216 raw bytes) and the private key (its
// 32-byte seed, mode 0600), and prints {"recipient_key": "<hex>"}: the hex
// form the export requests take as recipient_key.
//
// -open prints one JSON object per row, {"token": "...", "pan": "..."}, on
// stdout, then one JSON object on stderr with the manifest: recipient,
// requester, request_id (joins the artifact to the vault's audit), created_at,
// expires_at, expired, rows (the count the export was asked for) and opened
// (rows read; fewer when tokens were missing from the vault). It exits
// non-zero, after printing what it read, if the artifact does not open or is
// short. The opened rows are live card numbers: keep them only where the
// export was approved to go, and delete them by expires_at.
//
// It needs only core/envelope and the standard library, and never touches a
// vault or a vault credential.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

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
		pubOut  = flag.String("pub", "", "public key output (1,216 raw bytes); its hex form is printed")
		privOut = flag.String("priv", "", "private key output/input (32 raw bytes, the seed)")
		open    = flag.String("open", "", "open this sealed export with -priv: rows as JSON lines on stdout, the manifest as JSON on stderr")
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
	pub := priv.PublicKey().Bytes()
	if err := os.WriteFile(pubPath, pub, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(privPath, privBytes, 0o600); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"recipient_key": hex.EncodeToString(pub)})
}

func doOpen(sealedPath, privPath string) error {
	if privPath == "" {
		return fmt.Errorf("open needs -priv")
	}
	privBytes, err := os.ReadFile(privPath) // #nosec G304 -- the path comes from the operator's flags, environment or configuration
	if err != nil {
		return err
	}
	priv, err := envelope.ParsePrivateKey(privBytes)
	if err != nil {
		return fmt.Errorf("bad private key: %w", err)
	}
	f, err := os.Open(sealedPath) // #nosec G304 -- the path comes from the operator's flags, environment or configuration
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(os.Stdout)
	opened := 0
	m, err := envelope.Open(f, priv, func(row []byte) error {
		// Each row is "token,pan" — see vaultsvc/export.go.
		tok, pan, _ := strings.Cut(string(row), ",")
		opened++
		return enc.Encode(map[string]string{"token": tok, "pan": pan})
	})
	if m.Format != "" || m.RequestID != "" || m.Rows != 0 {
		_ = json.NewEncoder(os.Stderr).Encode(map[string]any{
			"recipient": m.Recipient, "requester": m.Requester, "request_id": m.RequestID,
			"created_at": m.CreatedAt, "expires_at": m.ExpiresAt, "expired": m.Expired(time.Now()),
			"rows": m.Rows, "opened": opened,
		})
	}
	return err
}
