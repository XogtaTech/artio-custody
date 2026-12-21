// Command fileexport is the export parser, separated from the DEK.
//
// It reads a token column from a parquet/avro file and asks the vault service to
// seal the corresponding PANs to a recipient key. What comes back is ciphertext,
// which it writes out. This process never holds the DEK and never sees a PAN:
// its input is tokens, its output is an envelope. A decoder bug here is a crash
// in a box with a token list and a sealed blob — not a key.
//
//	file -> [parse token column] -> POST /v1/export -> [sealed stream] -> file
//
// The old co-located mode ran this parsing on the DEK-holding node; moving it
// out is the same separation the ingest path got, applied to the more sensitive
// side. Imports are fileio and the standard library only.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/fileio"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fileexport:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		in             = flag.String("in", "", "input parquet/avro file with a token column")
		out            = flag.String("out", "", "write the sealed export here")
		endpoint       = flag.String("endpoint", "", "vault service base URL, e.g. https://tok-vaultsvc:8443")
		tokenColumn    = flag.String("token-column", "token", "token column in the input")
		recipientFile  = flag.String("recipient-key", "", "recipient MLKEM768-X25519 public key file (1,216 raw bytes or hex)")
		recipientName  = flag.String("recipient-name", "", "a label for the recipient, logged; the manifest names the key by its fingerprint")
		approvalIDs    = flag.String("approval-ids", "", "comma-separated approval ids, each recorded by an approver with POST /v1/export/approvals (needed above 10,000 rows)")
		printDigest    = flag.Bool("print-digest", false, "print the rows and tokens_sha256 an approver approves this export by, and exit")
		ttl            = flag.Duration("ttl", 0, "artifact lifetime; 0 uses the policy default")
		credential     = flag.String("credential", os.Getenv("VAULT_EXPORT_CREDENTIAL"), "bearer credential for the endpoint, inline; refused unless -allow-env-secrets, use -credential-file")
		credentialFile = flag.String("credential-file", os.Getenv("VAULT_EXPORT_CREDENTIAL_FILE"), "owner-only file holding the bearer credential")
		requireFiles   = flag.Bool(fileio.RequireSecretFilesFlag, false, fileio.RequireSecretFilesUsage)
		allowEnv       = flag.Bool(fileio.AllowEnvSecretsFlag, false, fileio.AllowEnvSecretsUsage)
		batchRows      = flag.Int("batch", fileio.DefaultBatchRows, "rows per read batch")
		timeout        = flag.Duration("timeout", 30*time.Minute, "overall timeout")
		clientCert     = flag.String("client-cert", "", "client certificate for mTLS")
		clientKey      = flag.String("client-key", "", "client key for mTLS")
		caCert         = flag.String("ca-cert", "", "CA bundle pinning the vault service certificate")
		allowLoopback  = flag.Bool(fileio.AllowLoopbackHTTPFlag, false, fileio.AllowLoopbackHTTPUsage)
	)
	flag.Parse()

	strict, err := fileio.SecretFilesRequired(*requireFiles, *allowEnv)
	if err != nil {
		return err
	}
	cred, warn, err := fileio.ResolveCredential("VAULT_EXPORT_CREDENTIAL", *credential, *credentialFile, strict)
	if err != nil {
		return err
	}
	if warn != "" {
		fmt.Fprintln(os.Stderr, "warning:", warn)
	}
	credential = &cred

	if *printDigest {
		if *in == "" {
			return errors.New("-print-digest needs -in")
		}
		tokens, err := readTokenColumn(*in, *tokenColumn, *batchRows)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"rows": len(tokens), "tokens_sha256": exportDigest(tokens),
		})
	}
	if *in == "" || *out == "" || *endpoint == "" || *recipientFile == "" {
		return errors.New("-in, -out, -endpoint and -recipient-key are required")
	}
	loopbackHTTP, err := fileio.LoopbackHTTPAllowed(*allowLoopback)
	if err != nil {
		return err
	}
	plaintext, err := fileio.CheckEndpoint(*endpoint, loopbackHTTP)
	if err != nil {
		return err
	}
	if plaintext {
		fmt.Fprintln(os.Stderr, "warning:", fileio.PlaintextWarning)
	}

	recipientHex, err := loadRecipientHex(*recipientFile)
	if err != nil {
		return err
	}
	tokens, err := readTokenColumn(*in, *tokenColumn, *batchRows)
	if err != nil {
		return err
	}
	if len(tokens) == 0 {
		return errors.New("the input file yielded no tokens")
	}

	// Refuses a malformed HTTPS_PROXY before any connection, and records on
	// stderr which proxy (redacted) the run used, or that it used none.
	if _, err := netproxy.Startup(slog.New(slog.NewTextHandler(os.Stderr, nil))); err != nil {
		return err
	}
	client, err := buildClient(*timeout, *clientCert, *clientKey, *caCert)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	body, err := json.Marshal(map[string]any{
		"tokens":         tokens,
		"recipient_key":  recipientHex,
		"recipient_name": *recipientName,
		"approval_ids":   splitCSV(*approvalIDs),
		"ttl_seconds":    int(ttl.Seconds()),
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", *endpoint+"/v1/export", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if *credential != "" {
		req.Header.Set("Authorization", "Bearer "+*credential)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&e)
		if e.Error != "" {
			return fmt.Errorf("vault service returned %d: %s", resp.StatusCode, e.Error)
		}
		return fmt.Errorf("vault service returned %d", resp.StatusCode)
	}

	// Stream the sealed bytes to a temp file, renamed on success.
	tmp := *out + ".partial"
	outF, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- -out plus .partial, the output the operator asked this CLI to write
	if err != nil {
		return err
	}
	n, cerr := io.Copy(outF, resp.Body)
	closeErr := outF.Close()
	if cerr != nil {
		os.Remove(tmp)
		return fmt.Errorf("streaming sealed export: %w", cerr)
	}
	if closeErr != nil {
		os.Remove(tmp)
		return closeErr
	}
	if err := os.Rename(tmp, *out); err != nil {
		os.Remove(tmp)
		return err
	}

	// Trailers arrive after the body is fully read.
	missing := resp.Trailer.Get("X-Missing-Count")
	rows := resp.Trailer.Get("X-Rows")
	fmt.Printf("exported in=%s out=%s bytes=%d rows=%s missing=%s\n", *in, *out, n, rows, missing)
	if missing != "" && missing != "0" {
		fmt.Fprintf(os.Stderr, "warning: %s tokens were not found — see section 7 on orphans\n", missing)
	}
	return nil
}

// readTokenColumn extracts the token column as a list of strings. It reads only
// tokens; no PAN is ever in this process.
func readTokenColumn(path, column string, batchRows int) ([]string, error) {
	f, err := os.Open(path) // #nosec G304 -- -in, the token file the operator asks this CLI to export
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cr fileio.ColumnReader
	switch fileio.DetectFormat(path) {
	case fileio.Parquet:
		info, serr := f.Stat()
		if serr != nil {
			return nil, serr
		}
		cr, err = fileio.OpenParquetColumn(f, info.Size(), column)
	case fileio.Avro:
		cr, err = fileio.OpenAvroColumn(f, column)
	default:
		return nil, fmt.Errorf("cannot tell the format of %q", path)
	}
	if err != nil {
		return nil, err
	}
	defer cr.Close()

	if batchRows <= 0 {
		batchRows = fileio.DefaultBatchRows
	}
	var tokens []string
	for {
		buf := make([][]byte, 0, batchRows)
		buf, rerr := cr.Read(buf, batchRows)
		for _, b := range buf {
			if b != nil {
				tokens = append(tokens, string(b))
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	return tokens, nil
}

// recipientKeyLen is the size of an MLKEM768-X25519 public key: the ML-KEM-768
// encapsulation key (1,184 bytes) and the X25519 key (32).
const recipientKeyLen = 1216

// loadRecipientHex reads an MLKEM768-X25519 public key (raw or hex) and returns
// its hex form for the request body. A 32-byte classical X25519 key is refused.
func loadRecipientHex(path string) (string, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- -recipient-key, the public key file the operator names; its size and form are checked below
	if err != nil {
		return "", err
	}
	if len(raw) == recipientKeyLen {
		return hex.EncodeToString(raw), nil
	}
	s := strings.TrimSpace(string(raw))
	if b, derr := hex.DecodeString(s); derr == nil && len(b) == recipientKeyLen {
		return s, nil
	}
	return "", fmt.Errorf("recipient key must be an MLKEM768-X25519 public key, %d raw bytes or %d hex chars; got %d bytes", recipientKeyLen, 2*recipientKeyLen, len(raw))
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func buildClient(timeout time.Duration, certFile, keyFile, caFile string) (*http.Client, error) {
	refuseRedirect := func(*http.Request, []*http.Request) error {
		return errors.New("fileexport: endpoint redirects are not permitted")
	}
	// The same proxy rule with and without TLS flags: HTTPS_PROXY/NO_PROXY
	// honoured, host-local addresses always direct, a malformed proxy
	// refused. TLS runs end to end through the tunnel and is verified against
	// the endpoint's name, never the proxy's.
	tr, err := netproxy.Transport()
	if err != nil {
		return nil, err
	}
	if certFile == "" && keyFile == "" && caFile == "" {
		return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: refuseRedirect}, nil
	}
	// TLS 1.3, the version the Custody services require: it carries the
	// hybrid post-quantum key exchange.
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("loading client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) // #nosec G304 -- -ca-cert, the CA bundle the operator names for the service connection
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr.TLSClientConfig = tlsCfg
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: refuseRedirect}, nil
}

// exportDigest is vaultsvc.ExportDigest, which this process does not import
// (its imports are fileio and the standard library): the hex SHA-256 of the
// tokens as sent, lower case, each followed by a newline. An approval names
// the export by it.
func exportDigest(tokens []string) string {
	h := sha256.New()
	for _, t := range tokens {
		h.Write([]byte(strings.ToLower(t)))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}
